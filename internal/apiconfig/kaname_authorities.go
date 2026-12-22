// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/kanameauthority"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const (
	kindKanameRegistrationURI = "spiffe://kaname.local/ns/prt-iori/sa/kacho-iori"
	maxKanameDescriptorSize   = 1 << 20
	laboratoryVaultIssuer     = "kaname.cloud.iam.v1.InternalIAMService.ExchangeVaultGrant"
)

var (
	kanameSourceRevision = regexp.MustCompile(`^[a-f0-9]{40}$`)
	kanameDescriptorHash = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

// KanameAuthorities pins the IAM registration descriptor and its read-only
// peer. The exchange settings are retained for the external lab issuer.
type KanameAuthorities struct {
	SourceRevision    string           `json:"sourceRevision"`
	DescriptorFile    string           `json:"descriptorFile"`
	DescriptorSHA256  string           `json:"descriptorSha256"`
	Registration      KanameScopedPeer `json:"registration"`
	VaultExchange     KanameScopedPeer `json:"vaultExchange"`
	VaultIssuerMethod string           `json:"vaultIssuerMethod,omitempty"`
}

type KanameScopedPeer struct {
	Address string `json:"address"`
	PeerURI string `json:"peerUri"`
	TLS     MTLS   `json:"tls"`
}

func (c KanameAuthorities) open(exchangeCaller string, direct bool, admission ...access.KanameConfig) (*kanameauthority.Clients, error) {
	method := c.VaultIssuerMethod
	if method == "" {
		if direct {
			return nil, errors.New("runtime.kanameAuthorities.vaultIssuerMethod is required for the direct Vault profile")
		}
		method = laboratoryVaultIssuer
	}
	descriptor, err := c.descriptor()
	if err != nil {
		return nil, err
	}
	registration, registrationLeaf, registrationURI, err := c.Registration.load()
	if err != nil {
		return nil, fmt.Errorf("load registration TLS: %w", err)
	}
	exchange, exchangeLeaf, exchangeURI, err := c.VaultExchange.load()
	if err != nil {
		return nil, fmt.Errorf("load Vault exchange TLS: %w", err)
	}
	if exchangeURI != exchangeCaller {
		return nil, errors.New("Vault exchange certificate URI must match platform.vault.caller")
	}
	for _, profile := range admission {
		for _, trust := range []*tls.Config{profile.TLSConfig, profile.RevocationTLSConfig} {
			if trust != nil && (reusesKanameIdentity(trust.Certificates, registrationLeaf, registrationURI) ||
				reusesKanameIdentity(trust.Certificates, exchangeLeaf, exchangeURI)) {
				return nil, errors.New("Kaname registration and Vault exchange require identities separate from API admission")
			}
		}
	}
	return kanameauthority.Open(descriptor, registration, exchange, method)
}

func (c KanameAuthorities) openRegistration(effectTLS *tls.Config, admission ...access.KanameConfig) (*kanameauthority.RegistrationClient, error) {
	descriptor, registration, err := c.loadRegistration(effectTLS, admission...)
	if err != nil {
		return nil, err
	}
	return kanameauthority.OpenRegistration(descriptor, registration)
}

// loadRegistration returns the exact key material checked for identity reuse.
// A caller may compare additional local identities before opening the client.
func (c KanameAuthorities) loadRegistration(effectTLS *tls.Config, admission ...access.KanameConfig) ([]byte, kanameauthority.Peer, error) {
	descriptor, err := c.registrationDescriptor()
	if err != nil {
		return nil, kanameauthority.Peer{}, err
	}
	registration, leaf, uri, err := c.Registration.load()
	if err != nil {
		return nil, kanameauthority.Peer{}, fmt.Errorf("load registration TLS: %w", err)
	}
	if effectTLS != nil && reusesKanameIdentity(effectTLS.Certificates, leaf, uri) {
		return nil, kanameauthority.Peer{}, errors.New("Kaname registration and Vault projection IAM require separate client identities")
	}
	for _, profile := range admission {
		for _, trust := range []*tls.Config{profile.TLSConfig, profile.RevocationTLSConfig} {
			if trust != nil && reusesKanameIdentity(trust.Certificates, leaf, uri) {
				return nil, kanameauthority.Peer{}, errors.New("Kaname registration requires an identity separate from API admission")
			}
		}
	}
	return descriptor, registration, nil
}

func (c Config) loadInstalledRegistration(effect *kanameauthority.Peer, admission []access.KanameConfig) ([]byte, kanameauthority.Peer, error) {
	profile := c.Runtime.KanameAuthorities
	if !c.protectedMetricsKaname() {
		return profile.loadRegistration(effect.TLS, admission...)
	}
	descriptor, err := profile.registrationDescriptor()
	if err != nil {
		return nil, kanameauthority.Peer{}, err
	}
	registration := kanameauthority.Peer{Address: profile.Registration.Address, PeerURI: profile.Registration.PeerURI}
	if err := c.rotateKanameAuthorityPeers(&registration, effect, admission); err != nil {
		return nil, kanameauthority.Peer{}, err
	}
	return descriptor, registration, nil
}

// rotateKanameAuthorityPeers retains the installed role boundaries when
// material changes. Both readers check current admission and authority keys
// before a connection can be reused.
func (c Config) rotateKanameAuthorityPeers(registration, effect *kanameauthority.Peer, admission []access.KanameConfig) error {
	hasEffect := effect.Address != ""
	if registration.PeerURI != kindKanameServerURI ||
		(hasEffect && (c.VaultProjectionAuthority == nil || effect.PeerURI != kindKanameServerURI)) {
		return errors.New("Kaname authorities require the installed server identity")
	}
	registrationFiles := c.Runtime.KanameAuthorities.Registration.TLS
	effectPeer := *effect
	var effectFiles MTLS
	if hasEffect {
		effectFiles = c.VaultProjectionAuthority.Kaname.TLS
	}
	type transport struct {
		config   *tls.Config
		deadline time.Time
	}
	read := func() (registration, effect transport, err error) {
		now := time.Now()
		registration.config, registration.deadline, err = loadSystemKanameTLS(registrationFiles, kindKanameRegistrationURI, now)
		if err != nil {
			return transport{}, transport{}, err
		}
		registrationLeaf := registration.config.Certificates[0].Leaf
		if hasEffect {
			effect.config, effect.deadline, err = loadSystemKanameTLS(effectFiles, kindKanameAPIEdgeURI, now)
			if err != nil {
				return transport{}, transport{}, err
			}
			if reusesKanameIdentity(effect.config.Certificates, registrationLeaf, kindKanameRegistrationURI) {
				return transport{}, transport{}, errors.New("Kaname registration and Vault projection IAM require separate client identities")
			}
		}
		if err := checkRotatedKanameAuthorityIdentities(registrationLeaf, effectPeer, effect.config, admission); err != nil {
			return transport{}, transport{}, err
		}
		return registration, effect, nil
	}
	registration.TLS = nil
	registration.ReadTLS = func() (*tls.Config, time.Time, error) {
		current, _, err := read()
		return current.config, current.deadline, err
	}
	if hasEffect {
		effect.TLS = nil
		effect.ReadTLS = func() (*tls.Config, time.Time, error) {
			_, current, err := read()
			return current.config, current.deadline, err
		}
	}
	return nil
}

func checkRotatedKanameAuthorityIdentities(registration *x509.Certificate, peer kanameauthority.Peer, effect *tls.Config, admission []access.KanameConfig) error {
	peer.TLS = effect
	for _, profile := range admission {
		if profile.ReadTLS != nil {
			current, err := profile.ReadTLS()
			if err != nil {
				return err
			}
			profile.TLSConfig, profile.RevocationTLSConfig = current.Primary, current.Revocation
		}
		for _, trust := range []*tls.Config{profile.TLSConfig, profile.RevocationTLSConfig} {
			if trust != nil && reusesKanameIdentity(trust.Certificates, registration, kindKanameRegistrationURI) {
				return errors.New("Kaname registration requires an identity separate from API admission")
			}
		}
		if effect != nil {
			if err := checkEffectAdmissionIdentity(peer, effect.Certificates[0].Leaf, kindKanameAPIEdgeURI, profile); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c KanameAuthorities) registrationDescriptor() ([]byte, error) {
	if c.VaultExchange != (KanameScopedPeer{}) || c.VaultIssuerMethod != "" {
		return nil, errors.New("protected Vault OAuth requires registration-only Kaname authorities")
	}
	return c.descriptor()
}

func (c KanameAuthorities) descriptor() ([]byte, error) {
	if !kanameSourceRevision.MatchString(c.SourceRevision) || !kanameDescriptorHash.MatchString(c.DescriptorSHA256) {
		return nil, errors.New("Kaname requires a full source revision and descriptor SHA-256")
	}
	descriptor, err := readMaterial(c.DescriptorFile, maxKanameDescriptorSize, false)
	if err != nil {
		return nil, errors.New("could not read trusted Kaname descriptors")
	}
	hash := sha256.Sum256(descriptor)
	if hex.EncodeToString(hash[:]) != c.DescriptorSHA256 {
		return nil, errors.New("Kaname descriptor SHA-256 differs from the installation pin")
	}
	return descriptor, nil
}

func (p KanameScopedPeer) load() (kanameauthority.Peer, *x509.Certificate, string, error) {
	trust, err := p.TLS.Load()
	if err != nil {
		return kanameauthority.Peer{}, nil, "", err
	}
	leaf := trust.Certificates[0].Leaf
	if leaf == nil || len(leaf.URIs) != 1 {
		return kanameauthority.Peer{}, nil, "", errors.New("client certificate requires a single SPIFFE URI")
	}
	uri := leaf.URIs[0].String()
	if !ownerhttp.ValidPeerURI(uri) || !ownerhttp.MatchesPeerURI(leaf, uri) || uri == p.PeerURI {
		return kanameauthority.Peer{}, nil, "", errors.New("client certificate requires a canonical identity separate from its peer")
	}
	return kanameauthority.Peer{Address: p.Address, PeerURI: p.PeerURI, TLS: trust}, leaf, uri, nil
}

func reusesKanameIdentity(certificates []tls.Certificate, leaf *x509.Certificate, uri string) bool {
	for _, certificate := range certificates {
		if certificate.Leaf == nil {
			continue
		}
		if bytes.Equal(certificate.Leaf.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo) {
			return true
		}
		for _, candidate := range certificate.Leaf.URIs {
			if candidate.String() == uri {
				return true
			}
		}
	}
	return false
}

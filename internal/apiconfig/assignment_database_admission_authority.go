// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderproof"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

// AssignmentDatabaseDecisionPin identifies the trusted public key for a
// database order decision role.
type AssignmentDatabaseDecisionPin struct {
	Issuer        string `json:"issuer"`
	KeyID         string `json:"keyId"`
	PublicKeyFile string `json:"publicKeyFile"`
}

func (p AssignmentDatabaseDecisionPin) load() (dborderproof.VerificationKey, error) {
	var empty dborderproof.VerificationKey
	if !jwsv1.ValidID(p.Issuer) || !jwsv1.ValidID(p.KeyID) || !validMaterialPath(p.PublicKeyFile) {
		return empty, dborderowner.ErrInvalid
	}
	key, err := loadD5LeasePublicKey(p.PublicKeyFile)
	if err != nil {
		return empty, dborderowner.ErrUnavailable
	}
	return dborderproof.VerificationKey{Issuer: p.Issuer, KeyID: p.KeyID, PublicKey: key}, nil
}

func assignmentDatabaseDecisionPins(owner *dborderbridge.NativeOwnerConfig, role dborderproof.Role,
	pin dborderproof.VerificationKey,
) (map[dborderproof.Role]dborderproof.VerificationKey, error) {
	for other, current := range owner.Proof.Keys {
		sameID := current.Issuer == pin.Issuer && current.KeyID == pin.KeyID
		sameKey := pin.PublicKey.Equal(current.PublicKey)
		if other == role && sameID && sameKey {
			continue
		}
		if other == role || sameID || sameKey {
			return nil, dborderowner.ErrDenied
		}
	}
	cnpg, bao := owner.CNPG, owner.OpenBao
	if pin.PublicKey.Equal(cnpg.Plan.ApprovalKey) || cnpg.Guard.UsesLeaseKey(pin.PublicKey) ||
		pin.PublicKey.Equal(bao.IssuanceVerificationKey) || pin.PublicKey.Equal(bao.Enrollment.LeasePublicKey) {
		return nil, dborderowner.ErrDenied
	}
	pins := maps.Clone(owner.Proof.Keys)
	if pins == nil {
		pins = make(map[dborderproof.Role]dborderproof.VerificationKey)
	}
	pins[role] = pin
	return pins, nil
}

// assignmentDatabaseAdmission enrolls the existing control-plane writer peer
// separately from the signer and its admission proof key.
type assignmentDatabaseAdmission struct {
	Owner                  ReadOwner                     `json:"owner"`
	Proof                  AssignmentDatabaseDecisionPin `json:"proof"`
	ServingCertificateFile string                        `json:"servingCertificateFile,omitempty"`
	PeerSPKISHA256         string                        `json:"peerSpkiSha256,omitempty"`
	ServingPinFile         string                        `json:"servingPinFile,omitempty"`
}

type loadedAssignmentDatabaseAdmission struct {
	peer ownerhttp.Config
	pin  dborderproof.VerificationKey
}

func (c assignmentDatabaseAdmission) servingMaterial() string {
	if c.ServingPinFile != "" {
		return c.ServingPinFile
	}
	return c.ServingCertificateFile
}

func (c assignmentDatabaseAdmission) open(budget time.Duration, claims *controllerEndpointClaims,
	reservedPaths ...string,
) (*loadedAssignmentDatabaseAdmission, error) {
	if claims == nil || claims.origins == nil || claims.identities == nil || budget <= 0 ||
		!distinctAssignmentDatabaseFiles(reservedPaths, c.Proof.PublicKeyFile, c.servingMaterial(),
			c.Owner.TLS.CertificateFile, c.Owner.TLS.KeyFile) || c.Proof.PublicKeyFile == c.Owner.TLS.CAFile ||
		c.servingMaterial() == c.Owner.TLS.CAFile {
		return nil, dborderowner.ErrInvalid
	}
	key, err := c.Proof.load()
	if err != nil {
		return nil, err
	}
	transport, peer, err := loadControllerEndpoint(c.Owner, budget)
	if err != nil {
		return nil, err
	}
	var spki [sha256.Size]byte
	shared := c.ServingPinFile != ""
	if shared {
		// Only the installed provisioner can call the additional order endpoints on
		// the already enrolled metadata listener. Check the entire client and CA
		// before adding the serving-key constraint for each TLS handshake.
		if c.ServingCertificateFile != "" || c.PeerSPKISHA256 != "" ||
			!claims.installedProxyEndpoint(peer, installationProxyDatabaseOrigin) ||
			!claims.databaseProvisioner || claims.databaseAdmission || !claims.origins[peer.Origin] ||
			claims.proxyRoots == nil || !claims.proxyRoots.Equal(transport.RootCAs) ||
			!bytes.Equal(claims.proxyLeaf, transport.ClientCertificate.Leaf.Raw) {
			return nil, dborderowner.ErrDenied
		}
		spki, err = databaseProjectedPin(c.ServingPinFile)
		if err != nil {
			return nil, err
		}
		transport.PeerSPKISHA256, transport.CancelDialWithRequest = spki, true
	} else {
		spki, err = ownerFingerprint(c.PeerSPKISHA256)
		if err != nil || spki == ([sha256.Size]byte{}) {
			return nil, dborderowner.ErrInvalid
		}
		if err := pinAssignmentDatabaseServingLeaf(&transport, c.ServingCertificateFile, spki); err != nil {
			return nil, err
		}
	}
	if err := databaseReferenceSeparateIdentities([]string{peer.PeerURI}, spki, key.PublicKey,
		[]vaultRouteIdentity{{&transport.ClientCertificate, x509.ExtKeyUsageClientAuth}}, nil); err != nil {
		return nil, dborderowner.ErrDenied
	}
	if shared {
		claims.databaseAdmission = true
	} else if !claimControllerEndpoint(peer, claims.origins, claims.identities) {
		return nil, dborderowner.ErrDenied
	}
	return &loadedAssignmentDatabaseAdmission{peer: transport, pin: key}, nil
}

func pinAssignmentDatabaseServingLeaf(transport *ownerhttp.Config, path string, spki [sha256.Size]byte) error {
	leaf, err := databaseReferencePinnedLeaf(path, spki)
	if err != nil {
		return dborderowner.ErrUnavailable
	}
	origin, err := url.Parse(transport.Origin)
	if err != nil || !ownerhttp.MatchesPeerURI(leaf, transport.PeerURI) {
		return dborderowner.ErrDenied
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: transport.RootCAs, DNSName: origin.Hostname(),
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		return dborderowner.ErrDenied
	}
	roots := x509.NewCertPool()
	roots.AddCertWithConstraint(leaf, func(chain []*x509.Certificate) error {
		if len(chain) != 1 || !chain[0].Equal(leaf) {
			return ownerhttp.ErrUnavailable
		}
		return nil
	})
	transport.RootCAs, transport.CancelDialWithRequest = roots, true
	return nil
}

// Bind to the factory's confirmed scope. The remote peer makes the admission
// decision. The local verifier separately rechecks that scope's live target.
func (c *loadedAssignmentDatabaseAdmission) bind(owner *dborderbridge.NativeOwnerConfig, registry dborderbridge.InstallationRegistry,
	binding dborderbridge.InstallationScopeBinding,
) error {
	if c == nil || owner == nil || owner.Admission != nil || owner.Proof.Checks.Admission != nil || !owner.Registry.EnvironmentScoped ||
		owner.Registry.Scope != binding.Scope || owner.ControllerID != binding.ControllerID ||
		owner.ControllerHomeAccountID != binding.HomeAccountID || owner.Registry.ClusterID != binding.ClusterID {
		return dborderowner.ErrInvalid
	}
	check, err := dborderbridge.NewInstallationAdmissionCheck(registry, binding)
	if err != nil {
		return err
	}
	client, err := newDatabaseOrderAdmissionClient(binding.Scope, binding.ControllerID, c.peer)
	if err != nil {
		return err
	}
	pins, err := assignmentDatabaseDecisionPins(owner, dborderproof.AdmissionRole, c.pin)
	if err != nil {
		return err
	}
	owner.Admission, owner.Proof.Checks.Admission, owner.Proof.Keys = client, check, pins
	return nil
}

func distinctAssignmentDatabaseFiles(reserved []string, paths ...string) bool {
	for i, path := range paths {
		if !validMaterialPath(path) || slices.Contains(reserved, path) || slices.Contains(paths[:i], path) {
			return false
		}
	}
	return true
}

// AssignmentDatabaseAdmissionSignerConfig opens the existing private
// admission listener in the provider authority. It has only its dedicated
// signing material and the enrolled caller identity.
type AssignmentDatabaseAdmissionSignerConfig struct {
	Listen   ControllerListener
	PeerURI  string
	PeerSPKI [sha256.Size]byte
	Proof    AssignmentDatabaseDecisionPin
	SeedFile string
	Provider *AssignmentDatabaseAdmissionProvider
}

// AssignmentDatabaseAdmissionProvider selects the provider's existing private
// profile and the separate client certificate enrolled for admission reads.
// Use the projected serving pins or an exact serving leaf and SPKI pin.
// Enrollment pins the native OpenBao namespace and mount incarnation.
type AssignmentDatabaseAdmissionProvider struct {
	Owner                  ReadOwner                               `json:"owner"`
	AdmissionPeer          AssignmentDatabaseAdmissionProviderPeer `json:"admissionPeer"`
	ServingPinsDirectory   string                                  `json:"servingPinsDirectory,omitempty"`
	ServingCertificateFile string                                  `json:"servingCertificateFile,omitempty"`
	PeerSPKISHA256         string                                  `json:"peerSpkiSha256,omitempty"`
	Enrollment             databaseidentity.OpenBaoEnrollment      `json:"enrollment"`
}

type loadedAssignmentDatabaseAdmissionProvider struct {
	confirm   func(context.Context, dborderbridge.InstallationScopeBinding) (time.Time, error)
	transport ownerhttp.Config
	serverPin [sha256.Size]byte
}

// OpenAssignmentDatabaseAdmissionSigner requires exactly one provider
// authority. The installed profile supplies that authority for the native
// provider. Other providers can supply their own policy callback.
func OpenAssignmentDatabaseAdmissionSigner(c AssignmentDatabaseAdmissionSignerConfig, registry dborderbridge.InstallationRegistry,
	settings dborderproof.Settings, authorize dborderproof.Check[dborderowner.Admission], reservedPaths ...string,
) (*http.Server, error) {
	if (c.Provider == nil) == (authorize == nil) {
		return nil, dborderowner.ErrInvalid
	}
	reserved := append(slices.Clone(reservedPaths), c.Listen.CertificateFile, c.Listen.KeyFile, c.Listen.ClientCAFile)
	if !distinctAssignmentDatabaseFiles(reserved, c.Proof.PublicKeyFile, c.SeedFile) {
		return nil, dborderowner.ErrInvalid
	}
	pin, err := c.Proof.load()
	if err != nil {
		return nil, err
	}
	private, err := loadEd25519SigningKey(c.SeedFile, true)
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	defer clear(private)
	if !pin.PublicKey.Equal(private.Public().(ed25519.PublicKey)) {
		return nil, dborderowner.ErrDenied
	}
	key := dborderproof.SigningKey{Issuer: pin.Issuer, KeyID: pin.KeyID, PrivateKey: private}
	var config dborderbridge.NativeAdmissionConfig
	var provider loadedAssignmentDatabaseAdmissionProvider
	if c.Provider == nil {
		config, err = dborderbridge.NewInstallationAdmissionConfig(registry, settings, key, authorize)
	} else {
		provider, err = c.Provider.load(registry, settings, append(reserved, c.Proof.PublicKeyFile, c.SeedFile))
		if err != nil {
			return nil, err
		}
		config, err = dborderbridge.NewInstallationProviderAdmissionConfig(registry, settings, key, provider.confirm)
	}
	if err != nil {
		return nil, err
	}
	server, err := databaseOrderAdmissionSignerListener(NativeDatabaseOrderAdmissionRuntime{
		Authority: config, Listen: c.Listen, PeerURI: c.PeerURI, PeerSPKI: c.PeerSPKI,
	})
	if err != nil {
		return nil, err
	}
	if c.Provider != nil {
		serving := &server.TLSConfig.Certificates[0]
		if err := provider.separateFromSigner(serving, c.PeerURI, c.PeerSPKI, pin.PublicKey); err != nil {
			return nil, err
		}
	}
	return server, nil
}

func (p loadedAssignmentDatabaseAdmissionProvider) separateFromSigner(serving *tls.Certificate, writerURI string,
	writerPin [sha256.Size]byte, proof ed25519.PublicKey,
) error {
	if err := databaseReferenceSeparateIdentities([]string{writerURI, p.transport.PeerURI}, writerPin, proof,
		[]vaultRouteIdentity{{serving, x509.ExtKeyUsageServerAuth}, {&p.transport.ClientCertificate, x509.ExtKeyUsageClientAuth}},
		[][sha256.Size]byte{p.serverPin}); err != nil {
		return dborderowner.ErrDenied
	}
	return nil
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"time"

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
	ServingCertificateFile string                        `json:"servingCertificateFile"`
	PeerSPKISHA256         string                        `json:"peerSpkiSha256"`
}

type loadedAssignmentDatabaseAdmission struct {
	peer ownerhttp.Config
	pin  dborderproof.VerificationKey
}

func (c assignmentDatabaseAdmission) open(budget time.Duration, claims *controllerEndpointClaims,
	reservedPaths ...string,
) (*loadedAssignmentDatabaseAdmission, error) {
	if claims == nil || claims.origins == nil || claims.identities == nil || budget <= 0 ||
		!distinctAssignmentDatabaseFiles(reservedPaths, c.Proof.PublicKeyFile, c.ServingCertificateFile,
			c.Owner.TLS.CertificateFile, c.Owner.TLS.KeyFile) || c.Proof.PublicKeyFile == c.Owner.TLS.CAFile ||
		c.ServingCertificateFile == c.Owner.TLS.CAFile {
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
	spki, err := ownerFingerprint(c.PeerSPKISHA256)
	if err != nil || spki == ([sha256.Size]byte{}) {
		return nil, dborderowner.ErrInvalid
	}
	leaf, err := databaseReferencePinnedLeaf(c.ServingCertificateFile, spki)
	if err != nil {
		return nil, err
	}
	origin, err := url.Parse(peer.Origin)
	if err != nil || !ownerhttp.MatchesPeerURI(leaf, peer.PeerURI) {
		return nil, dborderowner.ErrDenied
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: transport.RootCAs, DNSName: origin.Hostname(),
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		return nil, dborderowner.ErrDenied
	}
	if err := databaseReferenceSeparateIdentities([]string{peer.PeerURI}, spki, key.PublicKey,
		[]vaultRouteIdentity{{&transport.ClientCertificate, x509.ExtKeyUsageClientAuth}}, nil); err != nil {
		return nil, dborderowner.ErrDenied
	}
	if !claimControllerEndpoint(peer, claims.origins, claims.identities) {
		return nil, dborderowner.ErrDenied
	}
	roots := x509.NewCertPool()
	roots.AddCertWithConstraint(leaf, func(chain []*x509.Certificate) error {
		if len(chain) != 1 || !chain[0].Equal(leaf) {
			return ownerhttp.ErrUnavailable
		}
		return nil
	})
	transport.RootCAs, transport.CancelDialWithRequest = roots, true
	return &loadedAssignmentDatabaseAdmission{peer: transport, pin: key}, nil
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
}

// OpenAssignmentDatabaseAdmissionSigner keeps the provider authorization port
// mandatory and uses the signer side's own authenticated target transport.
func OpenAssignmentDatabaseAdmissionSigner(c AssignmentDatabaseAdmissionSignerConfig, registry dborderbridge.InstallationRegistry,
	settings dborderproof.Settings, authorize dborderproof.Check[dborderowner.Admission], reservedPaths ...string,
) (*http.Server, error) {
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
	config, err := dborderbridge.NewInstallationAdmissionConfig(registry, settings, dborderproof.SigningKey{
		Issuer: pin.Issuer, KeyID: pin.KeyID, PrivateKey: private,
	}, authorize)
	if err != nil {
		return nil, err
	}
	return databaseOrderAdmissionSignerListener(NativeDatabaseOrderAdmissionRuntime{
		Authority: config, Listen: c.Listen, PeerURI: c.PeerURI, PeerSPKI: c.PeerSPKI,
	})
}

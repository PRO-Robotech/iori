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
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/kanameauthority"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

// DatabaseReferenceAuthorities are supplied by the installation. ReadLease
// obtains a fresh signature from the independent OpenBao configuration
// authority. ReadCredential and IssueCredential obtain distinct scoped native
// credentials for the exact metadata and token-role paths respectively.
type DatabaseReferenceAuthorities struct {
	ReadLease       func(context.Context, dborderowner.OpenBaoBindingFenceRequest) (dborderowner.OpenBaoBindingSignedFenceLease, error)
	ReadCredential  func(context.Context, dborderowner.OpenBaoBindingIssuerEnrollment, string) (dborderowner.OpenBaoBindingEnrollmentCredential, error)
	IssueCredential func(context.Context, dborderowner.OpenBaoBindingIssuerEnrollment) (dborderowner.OpenBaoBindingIssuerCredential, error)
}

type databaseReferenceConfiguration struct {
	Version        int                      `json:"version"`
	InstallationID string                   `json:"installationId"`
	Address        databaseReferenceAddress `json:"address"`
	ClusterID      string                   `json:"clusterId"`
	NamespaceUID   string                   `json:"namespaceUid"`
	Listen         ControllerListener       `json:"listen"`
	Caller         routeReferenceCaller     `json:"caller"`
	Timeout        Duration                 `json:"timeout"`
	Database       Database                 `json:"database"`
	WAL            WALConfig                `json:"wal"`
	Kaname         KanameScopedPeer         `json:"kaname"`
	OpenBao        databaseReferenceOpenBao `json:"openBao"`
	Orders         []databaseReferenceOrder `json:"orders"`
}

type databaseReferenceAddress struct {
	AccountID     string `json:"accountId"`
	ProjectID     string `json:"projectId"`
	ApplicationID string `json:"applicationId"`
	EnvironmentID string `json:"environmentId"`
}

type databaseReferenceOpenBao struct {
	Origin                 string                       `json:"origin"`
	Namespace              string                       `json:"namespace"`
	KVMount                string                       `json:"kvMount"`
	DataPathPrefix         string                       `json:"dataPathPrefix"`
	CAFile                 string                       `json:"caFile"`
	ServingCertificateFile string                       `json:"servingCertificateFile"`
	ServerSPKISHA256       string                       `json:"serverSpkiSha256"`
	Generation             string                       `json:"generation"`
	MountAccessor          string                       `json:"mountAccessor"`
	LeasePublicKey         string                       `json:"leasePublicKey"`
	LeasePublicKeyFile     string                       `json:"leasePublicKeyFile,omitempty"`
	LeaseReceiptKeyFile    string                       `json:"leaseReceiptKeyFile,omitempty"`
	AuthMount              string                       `json:"authMount"`
	MountRead              databaseReferenceCertificate `json:"mountRead"`
	LeaseSigner            databaseReferenceLeaseSigner `json:"leaseSigner"`
}

type databaseReferenceOrder struct {
	RequestID           string                       `json:"requestId"`
	Role                string                       `json:"role"`
	Policy              string                       `json:"policy"`
	PolicyVersion       *int64                       `json:"policyVersion"`
	PolicyExpiresAt     string                       `json:"policyExpiresAt"`
	TokenExplicitMaxTTL Duration                     `json:"tokenExplicitMaxTtl"`
	Selectors           []databaseReferenceSelector  `json:"selectors"`
	RoleRead            databaseReferenceCertificate `json:"roleRead"`
	PolicyRead          databaseReferenceCertificate `json:"policyRead"`
	Issue               databaseReferenceCertificate `json:"issue"`
}

type databaseReferenceCertificate struct {
	Role                  string `json:"role"`
	Policy                string `json:"policy"`
	EntityID              string `json:"entityId"`
	CertificateFile       string `json:"certificateFile"`
	KeyFile               string `json:"keyFile"`
	CertificateCommonName string `json:"certificateCommonName,omitempty"`
	CertificateCAFile     string `json:"certificateCAFile,omitempty"`
}

type databaseReferenceLeaseSigner struct {
	Origin                 string `json:"origin"`
	PeerURI                string `json:"peerUri"`
	PeerSPKISHA256         string `json:"peerSpkiSha256"`
	ServingCertificateFile string `json:"servingCertificateFile"`
	ClientCertificateFile  string `json:"clientCertificateFile"`
	ClientKeyFile          string `json:"clientKeyFile"`
}

type databaseReferenceAuthorityMaterials struct {
	ports        DatabaseReferenceAuthorities
	signerPeer   string
	signerClient *tls.Certificate
	pins         [][sha256.Size]byte
}

type databaseReferenceSelector struct {
	ComponentID string `json:"componentId"`
	EnvName     string `json:"envName"`
	Key         string `json:"key"`
}

type databaseReferencePlan struct {
	registry     dborderowner.Config
	enrollments  []dborderowner.OpenBaoBindingIssuerEnrollment
	fences       []dborderowner.OpenBaoBindingFenceEnrollment
	declarations []dborderowner.DatabaseDeclarationEnrollment
	leaseKey     ed25519.PublicKey
	serverPin    [sha256.Size]byte
	tokenTTL     time.Duration
}

// OpenDatabaseReferenceOwner joins the original actor's fresh IAM decision,
// the WAL-confirmed published order registry, and the live OpenBao metadata
// observer. It serves the declaration route with one pinned API peer.
func OpenDatabaseReferenceOwner(ctx context.Context, path string, authorities DatabaseReferenceAuthorities) (*http.Server, func(), error) {
	if ctx == nil || ctx.Err() != nil || authorities.ReadLease == nil || authorities.ReadCredential == nil || authorities.IssueCredential == nil {
		return nil, nil, errors.New("database reference owner requires independent OpenBao enrollment and credential providers")
	}
	cfg, err := loadDatabaseReferenceConfiguration(path)
	if err != nil {
		return nil, nil, err
	}
	plan, err := cfg.plan()
	if err != nil {
		return nil, nil, err
	}
	return cfg.open(ctx, plan, databaseReferenceAuthorityMaterials{ports: authorities})
}

// OpenInstalledDatabaseReferenceOwner opens the production declaration route
// with native cert-auth credentials and the independent mTLS lease signer.
func OpenInstalledDatabaseReferenceOwner(ctx context.Context, path string) (*http.Server, func(), error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, nil, dborderowner.ErrUnavailable
	}
	cfg, err := loadDatabaseReferenceConfiguration(path)
	if err != nil {
		return nil, nil, err
	}
	plan, err := cfg.plan()
	if err != nil {
		return nil, nil, err
	}
	materials, err := cfg.installedAuthorities(plan)
	if err != nil {
		return nil, nil, err
	}
	return cfg.open(ctx, plan, materials)
}

func (cfg databaseReferenceConfiguration) open(ctx context.Context, plan databaseReferencePlan, materials databaseReferenceAuthorityMaterials) (*http.Server, func(), error) {
	timeout := cfg.Timeout.Value()
	callerPin, err := ownerFingerprint(cfg.Caller.SPKISHA256)
	if err != nil || callerPin == ([sha256.Size]byte{}) {
		return nil, nil, errors.New("database reference owner requires the exact API caller fingerprint")
	}
	peer := referencemeta.DatabaseOwnerPeer{Role: referencemeta.DatabaseDeclarationRole, URI: cfg.Caller.URI, SPKISHA256: callerPin}
	server, err := databaseOrderMetadataListener(cfg.Listen, []referencemeta.DatabaseOwnerPeer{peer}, timeout)
	if err != nil {
		return nil, nil, err
	}
	server.TLSConfig.MinVersion = tls.VersionTLS13
	kaname, _, _, err := cfg.Kaname.load()
	if err != nil {
		return nil, nil, err
	}
	walTLS, err := (ReferenceOwner{Owner: cfg.WAL.Owner, Timeout: cfg.WAL.Timeout}).load()
	if err != nil {
		return nil, nil, err
	}
	reserved := []string{peer.URI, cfg.Kaname.PeerURI, walTLS.PeerURI}
	identities := []vaultRouteIdentity{
		{&server.TLSConfig.Certificates[0], x509.ExtKeyUsageServerAuth},
		{&kaname.TLS.Certificates[0], x509.ExtKeyUsageClientAuth},
		{&walTLS.ClientCertificate, x509.ExtKeyUsageClientAuth},
	}
	if materials.signerClient != nil {
		reserved = append(reserved, materials.signerPeer)
		identities = append(identities, vaultRouteIdentity{materials.signerClient, x509.ExtKeyUsageClientAuth})
	}
	if err := databaseReferenceSeparateIdentities(reserved, callerPin, plan.leaseKey, identities, materials.pins); err != nil {
		return nil, nil, err
	}
	wal, err := walauthority.New(walauthority.Config{
		InstallationID: cfg.InstallationID, Profile: cfg.WAL.Profile, Origin: walTLS.Origin, PeerURI: walTLS.PeerURI,
		ClientCertificate: walTLS.ClientCertificate, RootCAs: walTLS.RootCAs, Timeout: walTLS.Timeout,
	})
	if err != nil {
		return nil, nil, err
	}
	observe, err := cfg.openBaoObserver(plan, materials.ports)
	if err != nil {
		return nil, nil, err
	}
	database, err := cfg.Database.Load()
	if err != nil {
		return nil, nil, err
	}
	iam, err := kanameauthority.OpenEffectReader(kaname)
	if err != nil {
		return nil, nil, err
	}
	declaration, err := dborderowner.NewDatabaseDeclarationIAM(dborderowner.DatabaseDeclarationIAMConfig{
		Scope: plan.registry.Scope, Peers: []referencemeta.DatabaseOwnerPeer{peer},
		Enrollments: plan.declarations, CheckSubject: iam.CheckSubject,
	})
	if err != nil {
		_ = iam.Close()
		return nil, nil, err
	}
	startup, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	reader, err := dborderowner.OpenMetadataReader(startup, database, plan.registry, wal)
	if err != nil {
		_ = iam.Close()
		return nil, nil, err
	}
	release := func() {
		reader.Close()
		_ = iam.Close()
	}
	metadata, err := reader.Metadata(declaration, nil, observe)
	if err != nil {
		release()
		return nil, nil, err
	}
	server.Handler, err = databaseOrderMetadataRoutes(referencemeta.DatabaseOwnerConfig{
		InstallationID: cfg.InstallationID, Peers: []referencemeta.DatabaseOwnerPeer{peer}, Timeout: timeout, Declaration: metadata,
	})
	if err != nil {
		release()
		return nil, nil, err
	}
	if err := reader.ConfirmReadiness(startup); err != nil {
		release()
		return nil, nil, err
	}
	return server, release, nil
}

func loadDatabaseReferenceConfiguration(path string) (databaseReferenceConfiguration, error) {
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return databaseReferenceConfiguration{}, errors.New("could not read trusted database reference configuration")
	}
	defer clear(raw)
	var cfg databaseReferenceConfiguration
	if err := decodeStrictJSON(raw, &cfg, "database reference configuration"); err != nil {
		return databaseReferenceConfiguration{}, err
	}
	if cfg.Version != 1 || cfg.Timeout.Value() <= 0 || cfg.Timeout.Value() > vaultkv.MaxOperationTime ||
		len(cfg.Orders) == 0 {
		return databaseReferenceConfiguration{}, errors.New("database reference configuration requires version 1, exact orders, and a timeout up to 3s")
	}
	return cfg, nil
}

func (cfg databaseReferenceConfiguration) plan() (databaseReferencePlan, error) {
	var none databaseReferencePlan
	key, err := cfg.OpenBao.loadLeasePublicKey()
	if err != nil {
		return none, err
	}
	serverPin, err := ownerFingerprint(cfg.OpenBao.ServerSPKISHA256)
	if err != nil || serverPin == ([sha256.Size]byte{}) {
		return none, errors.New("database reference owner requires the exact OpenBao server fingerprint")
	}
	scope := dborderowner.Scope{InstallationID: cfg.InstallationID, Address: store.Address(cfg.Address)}
	vault := vaultkv.Endpoint{Origin: cfg.OpenBao.Origin, Namespace: cfg.OpenBao.Namespace, KVMount: cfg.OpenBao.KVMount, AuthMode: vaultkv.AuthProtectedOAuth}
	registry := dborderowner.Config{Scope: scope, ClusterID: cfg.ClusterID, NamespaceUID: cfg.NamespaceUID,
		Vault: vault, VaultPathPrefix: cfg.OpenBao.DataPathPrefix}
	plan := databaseReferencePlan{registry: registry, leaseKey: key, serverPin: serverPin, tokenTTL: 30 * time.Second}
	orders := make(map[string]bool, len(cfg.Orders))
	for _, order := range cfg.Orders {
		binding, err := registry.ExpectedBinding(dborderowner.Key{Scope: scope, RequestID: order.RequestID})
		if err != nil || orders[order.RequestID] || order.PolicyVersion == nil || len(order.Selectors) == 0 {
			return none, errors.New("database reference requires a unique exact order and explicit policy version with enrolled selectors")
		}
		var expiry time.Time
		if order.PolicyExpiresAt != "" {
			expiry, err = time.Parse(time.RFC3339Nano, order.PolicyExpiresAt)
			if err != nil || expiry.IsZero() {
				return none, errors.New("database reference policyExpiresAt must be an RFC 3339 timestamp")
			}
		}
		orders[order.RequestID] = true
		entry := dborderowner.OpenBaoBindingIssuerEnrollment{
			Read: dborderowner.OpenBaoBindingRead{Scope: scope, Vault: vault, Version: binding.Reference.Version,
				Path: vault.KVMount + "/subkeys/" + strings.TrimPrefix(binding.Reference.Path, vault.KVMount+"/data/")},
			Role: order.Role, Policy: order.Policy,
		}
		plan.enrollments = append(plan.enrollments, entry)
		plan.fences = append(plan.fences, dborderowner.OpenBaoBindingFenceEnrollment{
			Enrollment: entry, PolicyVersion: *order.PolicyVersion, PolicyExpiresAt: expiry,
			TokenExplicitMaxTTL: order.TokenExplicitMaxTTL.Value(),
		})
		plan.tokenTTL = min(plan.tokenTTL, order.TokenExplicitMaxTTL.Value())
		for _, selector := range order.Selectors {
			plan.declarations = append(plan.declarations, dborderowner.DatabaseDeclarationEnrollment{
				ComponentID: selector.ComponentID, EnvName: selector.EnvName, Key: selector.Key,
				SourceID: binding.SourceID, Version: binding.LogicalVersion,
			})
		}
	}
	return plan, nil
}

func (c databaseReferenceOpenBao) loadLeasePublicKey() (ed25519.PublicKey, error) {
	if c.LeasePublicKeyFile == "" && c.LeaseReceiptKeyFile == "" {
		return decodeProofKey(c.LeasePublicKey)
	}
	raw, err := readMaterial(c.LeasePublicKeyFile, ed25519.PublicKeySize, false)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("could not read the D5 lease public key from OpenBao")
	}
	public := ed25519.PublicKey(raw)
	receipt, err := loadD5LeasePublicKey(c.LeaseReceiptKeyFile)
	if err != nil || !public.Equal(receipt) {
		return nil, errors.New("D5 lease public key differs from the installed receipt")
	}
	if c.LeasePublicKey != "" {
		pinned, err := decodeProofKey(c.LeasePublicKey)
		if err != nil || !public.Equal(pinned) {
			return nil, errors.New("D5 lease public key differs from the configured pin")
		}
	}
	return public, nil
}

func (cfg databaseReferenceConfiguration) installedAuthorities(plan databaseReferencePlan) (databaseReferenceAuthorityMaterials, error) {
	var none databaseReferenceAuthorityMaterials
	roots, err := LoadRoots(cfg.OpenBao.CAFile)
	if err != nil {
		return none, err
	}
	timeout := cfg.Timeout.Value()
	mountRead, err := cfg.OpenBao.MountRead.load()
	if err != nil {
		return none, err
	}
	pins := [][sha256.Size]byte{plan.serverPin, sha256.Sum256(mountRead.Certificate.Leaf.RawSubjectPublicKeyInfo)}
	enrollments := make([]dborderowner.OpenBaoBindingCredentialEnrollment, 0, len(cfg.Orders))
	for i, order := range cfg.Orders {
		roleRead, err := order.RoleRead.load()
		if err != nil {
			return none, err
		}
		policyRead, err := order.PolicyRead.load()
		if err != nil {
			return none, err
		}
		issue, err := order.Issue.load()
		if err != nil {
			return none, err
		}
		for _, profile := range []dborderowner.OpenBaoBindingCertificate{roleRead, policyRead, issue} {
			pins = append(pins, sha256.Sum256(profile.Certificate.Leaf.RawSubjectPublicKeyInfo))
		}
		enrollments = append(enrollments, dborderowner.OpenBaoBindingCredentialEnrollment{
			Enrollment: plan.enrollments[i], RoleRead: roleRead, PolicyRead: policyRead, Issue: issue,
		})
	}
	credentials, err := dborderowner.NewOpenBaoBindingCredentials(dborderowner.OpenBaoBindingCredentialsConfig{
		Scope: plan.registry.Scope, Vault: plan.registry.Vault, VaultPathPrefix: plan.registry.VaultPathPrefix,
		RootCAs: roots, ServerSPKISHA256: plan.serverPin, Timeout: timeout, AuthMount: cfg.OpenBao.AuthMount,
		MountRead: mountRead, Enrollments: enrollments,
	})
	if err != nil {
		return none, err
	}
	signer := cfg.OpenBao.LeaseSigner
	client, identity, signerPin, err := signer.open(timeout)
	if err != nil {
		return none, err
	}
	return databaseReferenceAuthorityMaterials{
		ports: DatabaseReferenceAuthorities{
			ReadLease: client.read, ReadCredential: credentials.ReadCredential, IssueCredential: credentials.IssueCredential,
		},
		signerPeer: signer.PeerURI, signerClient: identity, pins: append(pins, signerPin),
	}, nil
}

func (c databaseReferenceCertificate) load() (dborderowner.OpenBaoBindingCertificate, error) {
	pair, err := loadKeyPair(c.CertificateFile, c.KeyFile)
	if err != nil || pair.Leaf == nil {
		return dborderowner.OpenBaoBindingCertificate{}, errors.New("database reference requires a protected OpenBao cert-auth identity")
	}
	if c.CertificateCommonName != "" || c.CertificateCAFile != "" {
		roots, err := LoadRoots(c.CertificateCAFile)
		leaf := pair.Leaf
		if err != nil || c.CertificateCommonName == "" || leaf.Subject.CommonName != c.CertificateCommonName ||
			leaf.IsCA || leaf.KeyUsage != x509.KeyUsageDigitalSignature || len(leaf.UnknownExtKeyUsage) != 0 ||
			!slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}) ||
			len(leaf.DNSNames)+len(leaf.IPAddresses)+len(leaf.EmailAddresses)+len(leaf.URIs) != 0 {
			return dborderowner.OpenBaoBindingCertificate{}, errors.New("invalid issued OpenBao cert-auth identity")
		}
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
			return dborderowner.OpenBaoBindingCertificate{}, errors.New("OpenBao cert-auth identity differs from its enrolled issuer")
		}
	}
	return dborderowner.OpenBaoBindingCertificate{Role: c.Role, Policy: c.Policy, EntityID: c.EntityID, Certificate: pair}, nil
}

// DatabaseReferenceLeasePath is the listener path of the independent
// installation authority that can sign a challenged OpenBao fence lease.
const DatabaseReferenceLeasePath = "/v1/confirm-openbao-binding-fence"

const databaseReferenceLeaseLimit = 16 << 10

type databaseReferenceLeaseClient struct {
	http *ownerhttp.Client
}

func (s databaseReferenceLeaseSigner) open(timeout time.Duration) (databaseReferenceLeaseClient, *tls.Certificate, [sha256.Size]byte, error) {
	return s.openWithTrust(timeout, nil)
}

func (s databaseReferenceLeaseSigner) openWithTrust(timeout time.Duration, enrollmentTrust *databaseServerEnrollment) (databaseReferenceLeaseClient, *tls.Certificate, [sha256.Size]byte, error) {
	var none databaseReferenceLeaseClient
	var noPin [sha256.Size]byte
	origin, originErr := ioriclient.NormalizeOrigin(s.Origin)
	pin, pinErr := ownerFingerprint(s.PeerSPKISHA256)
	if originErr != nil || origin != s.Origin || pinErr != nil || pin == noPin || !ownerhttp.ValidPeerURI(s.PeerURI) {
		return none, nil, noPin, errors.New("database reference requires the exact HTTPS lease signer origin and peer")
	}
	roots, err := enrollmentTrust.leaseRoots(s.ServingCertificateFile, origin, s.PeerURI, pin)
	if err != nil {
		return none, nil, noPin, errors.New("database reference requires the pinned lease signer serving identity")
	}
	pair, err := loadKeyPair(s.ClientCertificateFile, s.ClientKeyFile)
	if err != nil {
		return none, nil, noPin, errors.New("database reference requires a distinct lease signer client identity")
	}
	client, err := ownerhttp.New(ownerhttp.Config{
		Origin: origin, Path: DatabaseReferenceLeasePath, PeerURI: s.PeerURI, RootCAs: roots, ClientCertificate: pair,
		Timeout: timeout, MinTLSVersion: tls.VersionTLS13, RequestLimit: databaseReferenceLeaseLimit, ResponseLimit: databaseReferenceLeaseLimit,
	})
	if err != nil {
		return none, nil, noPin, err
	}
	return databaseReferenceLeaseClient{http: client}, &pair, pin, nil
}

// The fence checks signature, freshness and bounds after the authenticated
// exchange. The transport also requires an unambiguous envelope echoing the
// precise request before giving the signed value to the fence.
func (c databaseReferenceLeaseClient) read(ctx context.Context, request dborderowner.OpenBaoBindingFenceRequest) (dborderowner.OpenBaoBindingSignedFenceLease, error) {
	var none dborderowner.OpenBaoBindingSignedFenceLease
	if ctx == nil || ctx.Err() != nil || c.http == nil {
		return none, dborderowner.ErrUnavailable
	}
	payload, err := json.Marshal(request)
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	raw, err := c.http.Post(ctx, payload)
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	defer clear(raw)
	var signed dborderowner.OpenBaoBindingSignedFenceLease
	if err := json.Unmarshal(raw, &signed); err != nil || len(signed.Signature) != ed25519.SignatureSize {
		return none, dborderowner.ErrUnavailable
	}
	response, err := json.Marshal(signed)
	if err != nil || !bytes.Equal(bytes.TrimSpace(raw), response) {
		return none, dborderowner.ErrUnavailable
	}
	echo, err := json.Marshal(signed.Lease.Request)
	if err != nil || !bytes.Equal(payload, echo) || ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	return signed, nil
}

func (cfg databaseReferenceConfiguration) openBaoObserver(plan databaseReferencePlan, authorities DatabaseReferenceAuthorities) (dborderowner.ObserveDatabaseBinding, error) {
	roots, err := LoadRoots(cfg.OpenBao.CAFile)
	if err != nil {
		return nil, err
	}
	serving, err := databaseReferenceServingRoots(cfg.OpenBao.ServingCertificateFile, plan.serverPin)
	if err != nil {
		return nil, err
	}
	registry := plan.registry
	timeout := cfg.Timeout.Value()
	fence, err := dborderowner.NewOpenBaoBindingFence(dborderowner.OpenBaoBindingFenceConfig{
		Reader: dborderowner.OpenBaoBindingEnrollmentReaderConfig{
			Scope: registry.Scope, Vault: registry.Vault, VaultPathPrefix: registry.VaultPathPrefix,
			RootCAs: roots, ServerSPKISHA256: plan.serverPin, Timeout: timeout,
			Enrollments: plan.enrollments, ReadCredential: authorities.ReadCredential,
		},
		Generation: cfg.OpenBao.Generation, MountAccessor: cfg.OpenBao.MountAccessor,
		LeasePublicKey: plan.leaseKey, Enrollments: plan.fences, ReadLease: authorities.ReadLease,
	})
	if err != nil {
		return nil, err
	}
	issue, err := dborderowner.NewOpenBaoBindingIssuer(dborderowner.OpenBaoBindingIssuerConfig{
		Scope: registry.Scope, Vault: registry.Vault, VaultPathPrefix: registry.VaultPathPrefix,
		RootCAs: roots, ServerSPKISHA256: plan.serverPin, Timeout: timeout, TokenTTL: plan.tokenTTL,
		Enrollments: plan.enrollments, Credential: authorities.IssueCredential, VerifyEnrollment: fence.VerifyEnrollment,
	})
	if err != nil {
		return nil, err
	}
	return dborderowner.NewOpenBaoDatabaseBindingObserver(dborderowner.OpenBaoDatabaseBindingConfig{
		Scope: registry.Scope, Vault: registry.Vault, VaultPathPrefix: registry.VaultPathPrefix,
		RootCAs: serving, Timeout: timeout, Issue: issue,
	})
}

// The metadata observer uses its own TLS connection after token issuance.
// Trust only the installed serving leaf on that connection.
func databaseReferenceServingRoots(path string, serverPin [sha256.Size]byte) (*x509.CertPool, error) {
	leaf, err := databaseReferencePinnedLeaf(path, serverPin)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return roots, nil
}

func databaseReferencePinnedLeaf(path string, serverPin [sha256.Size]byte) (*x509.Certificate, error) {
	invalid := errors.New("database reference owner requires the exact serving leaf")
	raw, err := readMaterial(path, maxCertificateSize, false)
	if err != nil {
		return nil, invalid
	}
	raw = bytes.TrimSpace(raw)
	block, extra := pem.Decode(raw)
	marker := []byte("-----BEGIN CERTIFICATE-----")
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 ||
		!bytes.HasPrefix(raw, marker) || bytes.Count(raw, marker) != 1 || len(bytes.TrimSpace(extra)) != 0 {
		return nil, invalid
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil || leaf.IsCA || leaf.KeyUsage&x509.KeyUsageCertSign != 0 ||
		sha256.Sum256(leaf.RawSubjectPublicKeyInfo) != serverPin {
		return nil, invalid
	}
	return leaf, nil
}

func databaseReferenceSeparateIdentities(reserved []string, callerPin [sha256.Size]byte, leaseKey ed25519.PublicKey,
	identities []vaultRouteIdentity, additionalPins [][sha256.Size]byte,
) error {
	leaseSPKI, err := x509.MarshalPKIXPublicKey(leaseKey)
	if err != nil || separateVaultRouteIdentities(reserved, identities) != nil {
		return errors.New("database reference owner requires separate enrolled API, WAL, and IAM identities")
	}
	leasePin := sha256.Sum256(leaseSPKI)
	if leasePin == callerPin {
		return errors.New("database reference owner requires an independent lease signer")
	}
	seen := map[[sha256.Size]byte]bool{leasePin: true, callerPin: true}
	for _, identity := range identities {
		additionalPins = append(additionalPins, sha256.Sum256(identity.certificate.Leaf.RawSubjectPublicKeyInfo))
	}
	for _, pin := range additionalPins {
		if seen[pin] {
			return errors.New("database reference owner requires separate signing and transport keys")
		}
		seen[pin] = true
	}
	return nil
}

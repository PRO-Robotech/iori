// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base32"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	// OpenBaoDatabaseDataAuthMount is dedicated to database data reader profiles.
	OpenBaoDatabaseDataAuthMount = "iori-database-data-cert"
	// OpenBaoDatabaseDataMaxTokenTTL leaves time for login and independent
	// readback within an installation lease that also covers the native token.
	OpenBaoDatabaseDataMaxTokenTTL = 5 * time.Second
)

// OpenBaoDatabaseDataRoleName names the cert role, exact read policy, entity,
// and certificate CommonName for one publication in one enrollment generation.
func OpenBaoDatabaseDataRoleName(generation, sourceID string) (string, error) {
	if !jwsv1.ValidJTI(generation) || !databaseidentity.ValidSourceID(sourceID) {
		return "", ErrInvalid
	}
	digest := sha256.Sum256([]byte("iori/database/openbao/data-reader-role/v1\x00" + generation + "\x00" + sourceID))
	return "db-data-" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(digest[:])), nil
}

// OpenBaoDatabaseDataIssuerEnrollment is the active registry entry. The full
// certificate DER digest pins the sole client leaf on the native cert role.
// Rotation changes the generation, thereby changing the native profile name.
type OpenBaoDatabaseDataIssuerEnrollment struct {
	SourceID          string
	Enrollment        databaseidentity.OpenBaoEnrollment
	AuthMountAccessor string
	EntityID, AliasID string
	CertificateSHA256 [sha256.Size]byte
	PolicyVersion     int64
	PolicyExpiresAt   time.Time
	TokenTTL          time.Duration
	Kubernetes        OpenBaoDatabaseDataKubernetesIdentity `json:",omitzero"`
}

// OpenBaoDatabaseDataAuthorization attests an independent, current decision
// over the original workload and exactly one selector and binding digest.
// A zero result denies the request.
type OpenBaoDatabaseDataAuthorization struct {
	Access                OpenBaoDatabaseDataAccess
	MeasuredAt, ExpiresAt time.Time
}

// OpenBaoDatabaseDataIssuerConfig pins an Environment and its active server.
// The issuer resolves enrollment and acquires the signed fence before login.
// ControllerLogin supplies the controller's challenge once through the fence
// callback before verifying native state and logging in. A local issuer supplies
// both LoadCertificate and ReadCredential instead.
type OpenBaoDatabaseDataIssuerConfig struct {
	Scope                 Scope
	Vault                 vaultkv.Endpoint
	VaultPathPrefix       string
	PrimaryVaultNamespace string
	RootCAs               *x509.CertPool
	ServerSPKISHA256      [sha256.Size]byte
	Timeout               time.Duration
	Authorize             func(context.Context, OpenBaoDatabaseDataAccess) (OpenBaoDatabaseDataAuthorization, error)
	ResolveEnrollment     func(context.Context, OpenBaoDatabaseDataAccess) (OpenBaoDatabaseDataIssuerEnrollment, error)
	LoadCertificate       func(context.Context, OpenBaoDatabaseDataIssuerEnrollment) (tls.Certificate, error)
	KubernetesJWT         func(context.Context, OpenBaoDatabaseDataFencePin) (string, time.Time, error)
	ReadCredential        func(context.Context, OpenBaoDatabaseDataProbe) (OpenBaoBindingEnrollmentCredential, error)
	LeasePublicKey        ed25519.PublicKey
	ReadLease             func(context.Context, OpenBaoDatabaseDataFenceRequest) (OpenBaoDatabaseDataSignedFenceLease, error)
	ControllerLogin       func(context.Context, OpenBaoDatabaseDataAccess, OpenBaoDatabaseDataFencePin,
		func(context.Context, [32]byte) (OpenBaoDatabaseDataSignedFenceLease, error)) (OpenBaoDatabaseDataLoginResult, error)
}

// OpenBaoDatabaseDataLoginResult is the one-use credential from cert login.
type OpenBaoDatabaseDataLoginResult struct {
	Token     string `json:"-"`
	ExpiresAt time.Time
}

func (OpenBaoDatabaseDataLoginResult) String() string {
	return "[OpenBao database data login result redacted]"
}

func (r OpenBaoDatabaseDataLoginResult) GoString() string {
	return r.String()
}

type openBaoDatabaseDataIssuer struct {
	config        OpenBaoDatabaseDataIssuerConfig
	loginEndpoint string
	probe         OpenBaoBindingEnrollmentReader
}

// NewOpenBaoDatabaseDataIssuer supplies the Guard's internal data credential
// port. Each request independently authorizes, observes the native enrollment,
// logs in once with its exact certificate, then confirms native state again.
func NewOpenBaoDatabaseDataIssuer(cfg OpenBaoDatabaseDataIssuerConfig) (IssueOpenBaoDatabaseDataCredential, error) {
	origin, err := validateOpenBaoDatabaseDataIssuerConfig(cfg)
	local := cfg.ControllerLogin == nil
	hasCredential := (cfg.LoadCertificate != nil) != (cfg.KubernetesJWT != nil)
	if err != nil || cfg.Authorize == nil || cfg.ResolveEnrollment == nil || cfg.ReadLease == nil ||
		(local && (!hasCredential || cfg.ReadCredential == nil)) ||
		(!local && (cfg.LoadCertificate != nil || cfg.KubernetesJWT != nil || cfg.ReadCredential != nil)) {
		return nil, ErrInvalid
	}
	cfg.RootCAs = cfg.RootCAs.Clone()
	cfg.LeasePublicKey = bytes.Clone(cfg.LeasePublicKey)
	cfg.Timeout = min(cfg.Timeout, vaultkv.MaxOperationTime)
	issuer := openBaoDatabaseDataIssuer{config: cfg}
	if local {
		issuer.configureLogin(origin)
	}
	return issuer.issue, nil
}

func validateOpenBaoDatabaseDataIssuerConfig(cfg OpenBaoDatabaseDataIssuerConfig) (url.URL, error) {
	origin, err := ioriclient.NormalizeOrigin(cfg.Vault.Origin)
	parsed, parseErr := url.Parse(origin)
	registry := Config{Scope: cfg.Scope, Vault: cfg.Vault, VaultPathPrefix: cfg.VaultPathPrefix}
	mount := cfg.Vault.KVMount
	first, _, _ := strings.Cut(mount, "/")
	relative, exactPrefix := strings.CutPrefix(cfg.VaultPathPrefix, mount+"/data/")
	root := cfg.Vault
	root.Namespace = cfg.PrimaryVaultNamespace
	if err != nil || parseErr != nil || origin != cfg.Vault.Origin || cfg.Vault.Validate() != nil || root.Validate() != nil ||
		cfg.Vault.AuthMode != vaultkv.AuthProtectedOAuth || !cfg.Scope.valid() || cfg.Vault.Namespace != cfg.Scope.openBaoNamespace() ||
		root.Namespace == databaseidentity.OpenBaoParentNamespace || strings.HasPrefix(root.Namespace, databaseidentity.OpenBaoParentNamespace+"/") ||
		first == "identity" || first == "cubbyhole" || strings.Contains(mount+"/", "/data/") ||
		!exactPrefix || relative == "" || !registry.validReference(registry.expectedBinding(Key{Scope: cfg.Scope, RequestID: "record"}).Reference) ||
		cfg.RootCAs == nil || cfg.RootCAs.Equal(x509.NewCertPool()) || cfg.ServerSPKISHA256 == ([sha256.Size]byte{}) || cfg.Timeout <= 0 ||
		len(cfg.LeasePublicKey) != ed25519.PublicKeySize || bytes.Equal(cfg.LeasePublicKey, make([]byte, ed25519.PublicKeySize)) {
		return url.URL{}, ErrInvalid
	}
	return *parsed, nil
}

func (i *openBaoDatabaseDataIssuer) configureLogin(origin url.URL) {
	i.loginEndpoint = i.config.Vault.Origin + "/v1/auth/" + OpenBaoDatabaseDataAuthMount + "/login"
	i.probe = OpenBaoBindingEnrollmentReader{origin: origin, http: openBaoDatabaseDataProbeClient(i.config)}
}

func (i *openBaoDatabaseDataIssuer) issue(ctx context.Context, access OpenBaoDatabaseDataAccess) (OpenBaoDatabaseDataCredential, error) {
	var none OpenBaoDatabaseDataCredential
	started := time.Now()
	if ctx == nil || ctx.Err() != nil || !started.Before(access.EvidenceExpiresAt) || !i.accepts(access) {
		return none, ErrDenied
	}
	ctx, cancel := context.WithDeadline(ctx, earlierOpenBaoDatabaseDataDeadline(started.Add(i.config.Timeout), access.EvidenceExpiresAt))
	defer cancel()
	approval, err := i.config.Authorize(ctx, access)
	now := time.Now()
	if err != nil || ctx.Err() != nil || approval.Access != access || approval.MeasuredAt.Before(started) || approval.MeasuredAt.After(now) ||
		!now.Before(approval.ExpiresAt) || approval.ExpiresAt.After(approval.MeasuredAt.Add(vaultkv.MaxOperationTime)) {
		return none, ErrUnavailable
	}
	ctx, cancelApproval := context.WithDeadline(ctx, approval.ExpiresAt)
	defer cancelApproval()
	entry, err := i.config.ResolveEnrollment(ctx, access)
	if err != nil || ctx.Err() != nil || !entry.valid(access) {
		return none, ErrUnavailable
	}
	entry.PolicyExpiresAt = entry.PolicyExpiresAt.UTC()
	role, err := OpenBaoDatabaseDataRoleName(entry.Enrollment.Generation, entry.SourceID)
	if err != nil {
		return none, ErrUnavailable
	}
	fence := OpenBaoDatabaseDataFencePin{Scope: i.config.Scope, Vault: i.config.Vault, Path: access.Path, Role: role,
		ServerSPKISHA256: i.config.ServerSPKISHA256, Enrollment: entry}
	result, validUntil, err := i.loginWithFence(ctx, access, fence)
	if err != nil || !result.valid(ctx, validUntil, entry.TokenTTL) {
		return none, ErrUnavailable
	}
	ctx, cancelFence := context.WithDeadline(ctx, validUntil)
	defer cancelFence()
	current, err := i.config.ResolveEnrollment(ctx, access)
	current.PolicyExpiresAt = current.PolicyExpiresAt.UTC()
	if err != nil || current != entry || ctx.Err() != nil || !time.Now().Before(result.ExpiresAt) {
		return none, ErrUnavailable
	}
	return OpenBaoDatabaseDataCredential{Access: access, Enrollment: entry.Enrollment, EnrollmentExpiresAt: validUntil,
		Token: result.Token, ExpiresAt: result.ExpiresAt.UTC()}, nil
}

func (i *openBaoDatabaseDataIssuer) localLogin(ctx context.Context, access OpenBaoDatabaseDataAccess, _ OpenBaoDatabaseDataFencePin,
	lease func(context.Context, [32]byte) (OpenBaoDatabaseDataSignedFenceLease, error),
) (OpenBaoDatabaseDataLoginResult, error) {
	var challenge [32]byte
	if _, err := rand.Read(challenge[:]); err != nil {
		return OpenBaoDatabaseDataLoginResult{}, ErrUnavailable
	}
	signed, err := lease(ctx, challenge)
	if err != nil {
		return OpenBaoDatabaseDataLoginResult{}, err
	}
	return i.login(ctx, access, signed)
}

// LoginOpenBaoDatabaseData verifies one signed fence on the infrastructure
// controller before observing OpenBao, loading the certificate and logging in.
func LoginOpenBaoDatabaseData(ctx context.Context, cfg OpenBaoDatabaseDataIssuerConfig, access OpenBaoDatabaseDataAccess,
	signed OpenBaoDatabaseDataSignedFenceLease,
) (OpenBaoDatabaseDataLoginResult, error) {
	origin, err := validateOpenBaoDatabaseDataIssuerConfig(cfg)
	if err != nil || (cfg.LoadCertificate != nil) == (cfg.KubernetesJWT != nil) || cfg.ReadCredential == nil || cfg.ControllerLogin != nil ||
		cfg.Authorize != nil || cfg.ResolveEnrollment != nil || cfg.ReadLease != nil {
		return OpenBaoDatabaseDataLoginResult{}, ErrInvalid
	}
	cfg.Timeout = min(cfg.Timeout, vaultkv.MaxOperationTime)
	issuer := openBaoDatabaseDataIssuer{config: cfg}
	issuer.configureLogin(origin)
	return issuer.login(ctx, access, signed)
}

func (i *openBaoDatabaseDataIssuer) login(ctx context.Context, access OpenBaoDatabaseDataAccess, signed OpenBaoDatabaseDataSignedFenceLease,
) (OpenBaoDatabaseDataLoginResult, error) {
	var none OpenBaoDatabaseDataLoginResult
	started := time.Now()
	if ctx == nil || ctx.Err() != nil || !started.Before(access.EvidenceExpiresAt) || !i.accepts(access) {
		return none, ErrDenied
	}
	lease, err := verifyOpenBaoDatabaseDataFenceLease(i.config.LeasePublicKey, signed, started)
	if err != nil {
		return none, ErrUnavailable
	}
	pin := lease.Request.Pin
	entry := pin.Enrollment
	role, err := OpenBaoDatabaseDataRoleName(entry.Enrollment.Generation, entry.SourceID)
	if err != nil || pin.Scope != i.config.Scope || pin.Vault != i.config.Vault || pin.Path != access.Path || pin.Role != role ||
		pin.ServerSPKISHA256 != i.config.ServerSPKISHA256 || !entry.valid(access) ||
		(entry.Kubernetes != (OpenBaoDatabaseDataKubernetesIdentity{})) != (i.config.KubernetesJWT != nil) {
		return none, ErrDenied
	}
	limit := earlierOpenBaoDatabaseDataDeadline(started.Add(i.config.Timeout), access.EvidenceExpiresAt)
	ctx, cancel := context.WithDeadline(ctx, earlierOpenBaoDatabaseDataDeadline(limit, lease.ValidUntil))
	defer cancel()
	loginCtx, cancelLogin := context.WithDeadline(ctx, lease.ValidUntil.Add(-entry.TokenTTL))
	defer cancelLogin()
	deadline, _ := loginCtx.Deadline()
	if loginCtx.Err() != nil || !time.Now().Before(deadline) {
		return none, ErrUnavailable
	}
	probes := openBaoDatabaseDataProbes{issuer: i, pin: pin, tokenHashes: make(map[[sha256.Size]byte]bool, 13)}
	if !probes.verify(loginCtx) {
		return none, ErrUnavailable
	}
	var token string
	var expires time.Time
	if i.config.KubernetesJWT != nil {
		token, expires, err = i.loginKubernetes(loginCtx, pin)
	} else {
		token, expires, err = i.loginCertificate(loginCtx, pin)
	}
	result := OpenBaoDatabaseDataLoginResult{Token: token, ExpiresAt: expires}
	if err != nil || loginCtx.Err() != nil || !probes.useToken(token) || !probes.verify(ctx) || !result.valid(ctx, lease.ValidUntil, entry.TokenTTL) {
		return none, ErrUnavailable
	}
	return result, nil
}

func (i *openBaoDatabaseDataIssuer) loginCertificate(ctx context.Context, pin OpenBaoDatabaseDataFencePin) (string, time.Time, error) {
	entry := pin.Enrollment
	certificate, err := i.config.LoadCertificate(ctx, entry)
	if err != nil || ctx.Err() != nil || len(certificate.Certificate) == 0 || sha256.Sum256(certificate.Certificate[0]) != entry.CertificateSHA256 {
		return "", time.Time{}, ErrUnavailable
	}
	profile, _, err := newOpenBaoBindingCertLogin(OpenBaoBindingCredentialsConfig{
		Enrollment: entry.Enrollment, RootCAs: i.config.RootCAs, ServerSPKISHA256: i.config.ServerSPKISHA256, Timeout: i.config.Timeout,
	}, OpenBaoBindingCertificate{Role: pin.Role, Policy: pin.Role, EntityID: entry.EntityID, Certificate: certificate})
	if err != nil || profile.commonName != pin.Role {
		return "", time.Time{}, ErrUnavailable
	}
	// The certificate login is a single POST. The decoder verifies the
	// echoed certificate identity, exact token policies and native use count.
	return profile.login(ctx, i.loginEndpoint, pin.Vault.Namespace, "1", entry.TokenTTL)
}

func (r OpenBaoDatabaseDataLoginResult) valid(ctx context.Context, leaseEnd time.Time, ttl time.Duration) bool {
	now := time.Now()
	deadline, _ := ctx.Deadline()
	return ctx.Err() == nil && len(r.Token) <= maxOpenBaoDatabaseDataToken && openBaoMetadataToken.MatchString(r.Token) &&
		now.Before(r.ExpiresAt) && !r.ExpiresAt.After(now.Add(ttl)) && !r.ExpiresAt.After(deadline) && !r.ExpiresAt.After(leaseEnd.Add(-ttl))
}

func (i *openBaoDatabaseDataIssuer) accepts(access OpenBaoDatabaseDataAccess) bool {
	s := access.Scope
	a := i.config.Scope.Address
	keys := (Publication{}).Keys()
	return s.Valid() && s.InstallationID == i.config.Scope.InstallationID && s.AccountID == a.AccountID && s.ProjectID == a.ProjectID &&
		s.ApplicationID == a.ApplicationID && s.EnvironmentID == a.EnvironmentID && s.VaultNamespace == i.config.PrimaryVaultNamespace &&
		jwsv1.ValidJTI(access.AttemptID) && ids.IsValid(access.ServiceAccountID, "sva") && ids.IsValid(access.ClientID, "soc") &&
		databaseDeclarationEnvName.MatchString(access.Selector.Slot) && databaseidentity.ValidSourceID(access.Selector.SourceID) &&
		jwsv1.ValidID(access.Selector.Version) && vaultinput.ValidKey(access.Selector.Key) && slices.Contains(keys[:], access.Selector.Key) &&
		workloaddelivery.ValidMaterialDigest(access.BindingDigest) && access.Vault == i.config.Vault && access.Enrollment.Valid() &&
		access.Version == openBaoDatabaseDataVersion && access.Path == i.config.VaultPathPrefix+"/"+access.Selector.SourceID
}

func (entry OpenBaoDatabaseDataIssuerEnrollment) valid(access OpenBaoDatabaseDataAccess) bool {
	authPrefix := "auth_cert_"
	if entry.Kubernetes != (OpenBaoDatabaseDataKubernetesIdentity{}) {
		authPrefix = "auth_kubernetes_"
		if entry.CertificateSHA256 != ([sha256.Size]byte{}) ||
			!entry.Kubernetes.Valid(entry.Enrollment.NamespaceID, entry.Enrollment.Generation, entry.SourceID) {
			return false
		}
	} else if entry.CertificateSHA256 == ([sha256.Size]byte{}) {
		return false
	}
	return entry.SourceID == access.Selector.SourceID && entry.Enrollment == access.Enrollment &&
		strings.HasPrefix(entry.AuthMountAccessor, authPrefix) && len(entry.AuthMountAccessor) > len(authPrefix) && jwsv1.ValidID(entry.AuthMountAccessor) &&
		validOpenBaoCertificateIdentity(entry.EntityID, entry.Enrollment.NamespaceID) &&
		validOpenBaoCertificateIdentity(entry.AliasID, entry.Enrollment.NamespaceID) && entry.EntityID != entry.AliasID &&
		entry.PolicyVersion >= 0 &&
		(entry.PolicyExpiresAt.IsZero() || time.Now().Before(entry.PolicyExpiresAt)) &&
		entry.TokenTTL >= time.Second && entry.TokenTTL <= OpenBaoDatabaseDataMaxTokenTTL && entry.TokenTTL%time.Second == 0
}

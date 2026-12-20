// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// OpenBaoBindingNativeEnrollment is an independently verified installation
// record for this exact claim. ValidUntil bounds the guarantee that the
// installed role, create-only literal policy, active KV mount and audit device
// configuration cannot change. The pre-provisioned token role must issue
// orphan service tokens without an entity, aliases, default policy or renewal.
// The enrolled audit device must HMAC accessors and the effect request header.
type OpenBaoBindingNativeEnrollment struct {
	Query        OpenBaoBindingIssuanceQuery
	Role, Policy string
	ValidUntil   time.Time
	Enrollment   databaseidentity.OpenBaoEnrollment `json:",omitzero"`
}

// OpenBaoBindingNativeRequestCredential is the short-lived credential for
// exactly one native API route, independent of the one-use token being minted.
// Path omits /v1/. The create role credential has no use limit because OpenBao
// refuses to mint children from use-limited credentials.
type OpenBaoBindingNativeRequestCredential struct {
	Token     string
	Namespace string
	Path      string
	ExpiresAt time.Time
}

// OpenBaoBindingNativeCredentialSource supplies a freshly enrolled credential
// whose effective ACL is limited to the returned route and namespace.
type OpenBaoBindingNativeCredentialSource func(context.Context, OpenBaoBindingNativeEnrollment) (OpenBaoBindingNativeRequestCredential, error)

// OpenBaoBindingNativeIssuerConfig enrols different, exact native credentials
// for role creation, delegated accessor lookup and audit hashing. Audit hashes
// are available through the root namespace only. AuditEpochHMAC is the
// independently enrolled native HMAC for OpenBaoBindingAuditEpochInput.
// VerifyEnrollment checks that the named policy permits only create on the
// claim's literal KV data path and that the role, mount, and audit device match
// the pinned source. It must derive its evidence independently of the claim.
type OpenBaoBindingNativeIssuerConfig struct {
	Scope             dborderowner.Scope
	Audit             OpenBaoAuditSource
	VaultPathPrefix   string
	EnvironmentScoped bool
	// ScalarTokenCreate selects the exact OpenBao 2.7.3 ACL parameters used
	// by V2 Environment-scoped issuance roles.
	ScalarTokenCreate bool
	Generation        string
	AuditDevicePath   string
	AuditEpochHMAC    string
	RootCAs           *x509.CertPool
	ServerSPKISHA256  [sha256.Size]byte
	Timeout           time.Duration
	TokenTTL          time.Duration
	ClockUncertainty  time.Duration
	VerifyEnrollment  func(context.Context, OpenBaoBindingIssuanceQuery) (OpenBaoBindingNativeEnrollment, error)
	CreateCredential  OpenBaoBindingNativeCredentialSource
	LookupCredential  OpenBaoBindingNativeCredentialSource
	AuditCredential   OpenBaoBindingNativeCredentialSource
	initialWrite      *openBaoInitialWrite
}

type OpenBaoBindingNativeIssuer struct {
	config OpenBaoBindingNativeIssuerConfig
	origin url.URL
	client *http.Client
}

const (
	openBaoNativeCreate = "auth/token/create/"
	openBaoNativeLookup = "auth/token/lookup-accessor"
	openBaoNativeAudit  = "sys/audit-hash/"
)

var openBaoNativeName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,127}$`)

// OpenBaoBindingAuditEpochInput is a non-secret, domain-separated input whose
// native audit HMAC pins the exact device salt epoch.
func OpenBaoBindingAuditEpochInput(source OpenBaoAuditSource) string {
	return "iori-database-binding-audit-epoch-v1:" + source.DeviceEpoch
}

func NewOpenBaoBindingNativeIssuer(cfg OpenBaoBindingNativeIssuerConfig) (*OpenBaoBindingNativeIssuer, error) {
	vault := cfg.Audit.Vault
	origin, err := ioriclient.NormalizeOrigin(vault.Origin)
	mount, _, _ := strings.Cut(vault.KVMount+"/data/", "/data/")
	mountFirst, _, _ := strings.Cut(mount, "/")
	dataPrefix := mount + "/data/"
	probe := workloaddelivery.Reference{Path: cfg.VaultPathPrefix + "/db-" + strings.Repeat("0", 64), Version: "1"}
	if err != nil || origin != vault.Origin || vault.Validate() != nil || vault.AuthMode != vaultkv.AuthProtectedOAuth ||
		mount != vault.KVMount || mountFirst == "identity" || mountFirst == "cubbyhole" ||
		!strings.HasPrefix(cfg.VaultPathPrefix, dataPrefix) || len(cfg.VaultPathPrefix) <= len(dataPrefix) ||
		!validBindingCoordinate(vault, probe) || !validBindingScope(cfg.Scope) ||
		!jwsv1.ValidID(cfg.Audit.DeviceID) || !jwsv1.ValidJTI(cfg.Audit.DeviceEpoch) ||
		!jwsv1.ValidID(cfg.Audit.MountAccessor) || !jwsv1.ValidID(cfg.Audit.NamespaceID) ||
		(vault.Namespace == "") != (cfg.Audit.NamespaceID == "root") ||
		(cfg.ScalarTokenCreate && !cfg.EnvironmentScoped) ||
		(cfg.EnvironmentScoped && !matchesOpenBaoEnrollment(cfg.Scope, cfg.Audit, true, openBaoScopedEnrollment(cfg.Audit, cfg.Generation))) ||
		!openBaoNativeName.MatchString(cfg.AuditDevicePath) || !auditHMAC(cfg.AuditEpochHMAC) ||
		cfg.RootCAs == nil || cfg.RootCAs.Equal(x509.NewCertPool()) || cfg.ServerSPKISHA256 == ([sha256.Size]byte{}) ||
		cfg.Timeout <= 0 || cfg.TokenTTL < time.Second || cfg.TokenTTL > maxOpenBaoBindingTTL || cfg.TokenTTL%time.Second != 0 ||
		cfg.ClockUncertainty < 0 || cfg.ClockUncertainty > maxOpenBaoBindingTTL || cfg.VerifyEnrollment == nil ||
		cfg.CreateCredential == nil || cfg.LookupCredential == nil || cfg.AuditCredential == nil {
		return nil, dborderowner.ErrInvalid
	}
	parsed, err := url.Parse(origin)
	if err != nil {
		return nil, dborderowner.ErrInvalid
	}
	cfg.Timeout = min(cfg.Timeout, vaultkv.MaxOperationTime)
	client := openBaoBindingClient(OpenBaoBrokerConfig{RootCAs: cfg.RootCAs.Clone(), Timeout: cfg.Timeout})
	client.Transport.(*http.Transport).TLSClientConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 || sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != cfg.ServerSPKISHA256 {
			return dborderowner.ErrUnavailable
		}
		return nil
	}
	return &OpenBaoBindingNativeIssuer{config: cfg, origin: *parsed, client: client}, nil
}

// Issue performs a single native create for a previously authenticated exact
// claim. It withholds the token unless native lookup and audit hashing succeed.
// The caller must persist the returned issuance record before releasing the
// credential to the broker. An inconclusive native request is never replayed.
func (i *OpenBaoBindingNativeIssuer) Issue(ctx context.Context, claim OpenBaoBindingClaim) (OpenBaoBindingCredential, OpenBaoBindingIssuance, error) {
	var credential OpenBaoBindingCredential
	var issuance OpenBaoBindingIssuance
	if i == nil || ctx == nil || ctx.Err() != nil {
		return credential, issuance, dborderowner.ErrUnavailable
	}
	deadline, bounded := ctx.Deadline()
	if !i.matchesClaim(claim) {
		return credential, issuance, dborderowner.ErrDenied
	}
	if !bounded {
		return credential, issuance, dborderowner.ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, i.config.Timeout)
	defer cancel()
	query := OpenBaoBindingIssuanceQuery{Claim: claim, Source: i.config.Audit}
	enrollment, err := i.config.VerifyEnrollment(ctx, query)
	if err != nil || ctx.Err() != nil || enrollment.Query != query ||
		!matchesOpenBaoEnrollment(i.config.Scope, query.Source, i.config.EnvironmentScoped, enrollment.Enrollment) ||
		(i.config.EnvironmentScoped && enrollment.Enrollment.Generation != i.config.Generation) ||
		!openBaoNativeName.MatchString(enrollment.Role) || !openBaoNativeName.MatchString(enrollment.Policy) ||
		enrollment.Policy == "default" || enrollment.Policy == "root" || !time.Now().Before(enrollment.ValidUntil) {
		return credential, issuance, bindingPortError(err)
	}
	if i.config.initialWrite == nil {
		deadline = earlierOpenBaoTime(deadline, enrollment.ValidUntil)
	} else {
		// Attest the mint under the current readback. Only the paired broker
		// can use the resulting token, after rechecking the generation.
		var cancelEnrollment context.CancelFunc
		ctx, cancelEnrollment = context.WithDeadline(ctx, enrollment.ValidUntil)
		defer cancelEnrollment()
	}
	createPath := openBaoNativeCreate + enrollment.Role
	auditPath := openBaoNativeAudit + i.config.AuditDevicePath
	namespace := query.Source.Vault.Namespace
	create, err := nativeOpenBaoCredential(ctx, i.config.CreateCredential, enrollment, createPath, namespace)
	if err != nil {
		return credential, issuance, err
	}
	lookup, err := nativeOpenBaoCredential(ctx, i.config.LookupCredential, enrollment, openBaoNativeLookup, namespace)
	if err != nil {
		return credential, issuance, err
	}
	audit, err := nativeOpenBaoCredential(ctx, i.config.AuditCredential, enrollment, auditPath, "")
	if err != nil || create.Token == lookup.Token || create.Token == audit.Token || lookup.Token == audit.Token {
		return credential, issuance, dborderowner.ErrUnavailable
	}
	challenge := OpenBaoBindingAuditEpochInput(query.Source)
	if i.hashNative(ctx, audit, challenge) != i.config.AuditEpochHMAC {
		return credential, issuance, dborderowner.ErrUnavailable
	}
	started := time.Now()
	skew := i.config.ClockUncertainty
	ttl := min(i.config.TokenTTL, deadline.Sub(started)-skew).Truncate(time.Second)
	if ttl < time.Second {
		return credential, issuance, dborderowner.ErrUnavailable
	}
	var body any = nativeOpenBaoCreateBody(enrollment.Policy, ttl)
	if i.config.ScalarTokenCreate {
		body = nativeOpenBaoScalarCreateBody(enrollment.Policy, ttl)
	}
	token, accessor, actualTTL := nativeOpenBaoCreated(i.postNative(ctx, create, body), enrollment.Policy, ttl)
	issued := time.Now()
	if token == "" || token == create.Token || token == lookup.Token || token == audit.Token {
		return credential, issuance, dborderowner.ErrUnavailable
	}
	nativeIssue, nativeExpiry := nativeOpenBaoLookupResult(i.postNative(ctx, lookup, nativeOpenBaoAccessorBody{Accessor: accessor}),
		accessor, enrollment, createPath, actualTTL, ttl)
	if nativeIssue.Before(started.Add(-skew)) || nativeIssue.After(issued.Add(skew)) || nativeExpiry.Add(skew).After(deadline) {
		return credential, issuance, dborderowner.ErrUnavailable
	}
	expires := earlierOpenBaoTime(started.Add(actualTTL), nativeExpiry.Add(-skew)).UTC().Truncate(time.Microsecond)
	if !time.Now().Before(expires) {
		return credential, issuance, dborderowner.ErrUnavailable
	}
	accessorHash := i.hashNative(ctx, audit, accessor)
	correlationHash := i.hashNative(ctx, audit, claim.Request.RequestID)
	if !auditHMAC(accessorHash) || !auditHMAC(correlationHash) || accessorHash == correlationHash ||
		i.hashNative(ctx, audit, challenge) != i.config.AuditEpochHMAC || ctx.Err() != nil || !time.Now().Before(expires) {
		return credential, issuance, dborderowner.ErrUnavailable
	}
	return OpenBaoBindingCredential{Claim: claim, Token: token, ExpiresAt: expires},
		OpenBaoBindingIssuance{Query: query, AccessorHash: accessorHash, CorrelationHash: correlationHash,
			IssuedAt: issued.UTC().Truncate(time.Microsecond), ExpiresAt: expires, Enrollment: enrollment.Enrollment}, nil
}

func (i *OpenBaoBindingNativeIssuer) matchesClaim(claim OpenBaoBindingClaim) bool {
	intent, binding := claim.Request.Intent, claim.Target.Binding
	return claim.Target.Vault == i.config.Audit.Vault && intent.Order.Key.Scope == i.config.Scope &&
		intent.Operation == dborderowner.CreateBinding && jwsv1.ValidJTI(claim.Request.RequestID) &&
		jwsv1.ValidJTI(intent.Order.AttemptID) && jwsv1.ValidJTI(intent.Order.DecisionID) && dnsLabel.MatchString(intent.Order.Key.RequestID) &&
		bindingSourceID.MatchString(binding.SourceID) && binding.LogicalVersion == "initial" &&
		binding.Reference.Path == i.config.VaultPathPrefix+"/"+binding.SourceID && validBindingCoordinate(claim.Target.Vault, binding.Reference)
}

func nativeOpenBaoCredential(ctx context.Context, issue OpenBaoBindingNativeCredentialSource, enrollment OpenBaoBindingNativeEnrollment,
	path, namespace string,
) (OpenBaoBindingNativeRequestCredential, error) {
	started := time.Now()
	credential, err := issue(ctx, enrollment)
	if err != nil || ctx.Err() != nil || credential.Path != path || credential.Namespace != namespace ||
		!time.Now().Before(credential.ExpiresAt) || credential.ExpiresAt.After(started.Add(maxOpenBaoBindingTTL)) ||
		len(credential.Token) > maxOpenBaoBindingToken || !openBaoBindingToken.MatchString(credential.Token) {
		return OpenBaoBindingNativeRequestCredential{}, bindingPortError(err)
	}
	return credential, nil
}

func earlierOpenBaoTime(first, second time.Time) time.Time {
	if first.Before(second) {
		return first
	}
	return second
}

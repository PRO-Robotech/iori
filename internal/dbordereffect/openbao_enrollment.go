// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// OpenBaoBindingEnrollmentLease is signed by the outside installation authority
// that controls mutation of this generation. It promises that the pinned active
// origin, native namespace, mount, role and policy remain as enrolled through
// ValidUntil. IssuedAt and ValidUntil use the reader's time domain. The lease
// selects an audit source. Audit device and header settings require separate proof.
type OpenBaoBindingEnrollmentLease struct {
	Query            OpenBaoBindingIssuanceQuery
	Generation       string
	ServerSPKISHA256 [sha256.Size]byte
	Role, Policy     string
	IssuedAt         time.Time
	ValidUntil       time.Time
}

// OpenBaoBindingEnrollmentReadback confirms the role, ACL and mount named by
// the signed lease. It carries neither a native response nor a credential.
type OpenBaoBindingEnrollmentReadback struct {
	Lease      OpenBaoBindingEnrollmentLease
	Enrollment databaseidentity.OpenBaoEnrollment `json:",omitzero"`
	MeasuredAt time.Time
}

// OpenBaoBindingEnrollmentReaderConfig enrolls a single active generation and
// the independent authorities for its lease and exact native read privileges.
// ReadCredential supplies a separate short-lived credential whose only effect
// is read on the supplied path. For a scoped namespace record, the credential
// belongs to the parent namespace. Other paths use the leased namespace. The
// adapter uses each credential for one GET. ExpectedBinding derives the initial
// binding from the owner registry.
type OpenBaoBindingEnrollmentReaderConfig struct {
	Scope             dborderowner.Scope
	Audit             OpenBaoAuditSource
	VaultPathPrefix   string
	Generation        string
	EnvironmentScoped bool
	RootCAs           *x509.CertPool
	ServerSPKISHA256  [sha256.Size]byte
	LeasePublicKey    ed25519.PublicKey
	Timeout           time.Duration
	ExpectedBinding   func(dborderowner.Key) (dborderowner.Binding, error)
	ReadLease         func(context.Context, OpenBaoBindingIssuanceQuery) (OpenBaoBindingEnrollmentLease, []byte, error)
	ReadCredential    func(context.Context, OpenBaoBindingEnrollmentLease, string) (OpenBaoBindingNativeRequestCredential, error)
}

type OpenBaoBindingEnrollmentReader struct {
	cfg    OpenBaoBindingEnrollmentReaderConfig
	origin url.URL
	client *http.Client
}

func NewOpenBaoBindingEnrollmentReader(cfg OpenBaoBindingEnrollmentReaderConfig) (*OpenBaoBindingEnrollmentReader, error) {
	vault := cfg.Audit.Vault
	dataPrefix := vault.KVMount + "/data/"
	probe := workloaddelivery.Reference{Path: cfg.VaultPathPrefix + "/db-" + strings.Repeat("0", 64), Version: "1"}
	if !validOpenBaoBindingAudit(cfg.Audit) || !validBindingScope(cfg.Scope) ||
		(cfg.EnvironmentScoped && !matchesOpenBaoEnrollment(cfg.Scope, cfg.Audit, true, openBaoScopedEnrollment(cfg.Audit, cfg.Generation))) ||
		!strings.HasPrefix(cfg.VaultPathPrefix, dataPrefix) || len(cfg.VaultPathPrefix) <= len(dataPrefix) ||
		!validBindingCoordinate(vault, probe) || !jwsv1.ValidJTI(cfg.Generation) || cfg.Timeout <= 0 ||
		cfg.RootCAs == nil || cfg.RootCAs.Equal(x509.NewCertPool()) || cfg.ServerSPKISHA256 == ([sha256.Size]byte{}) ||
		len(cfg.LeasePublicKey) != ed25519.PublicKeySize || bytes.Equal(cfg.LeasePublicKey, make([]byte, ed25519.PublicKeySize)) ||
		cfg.ExpectedBinding == nil || cfg.ReadLease == nil || cfg.ReadCredential == nil {
		return nil, dborderowner.ErrInvalid
	}
	origin, err := url.Parse(vault.Origin)
	if err != nil {
		return nil, dborderowner.ErrInvalid
	}
	cfg.Timeout = min(cfg.Timeout, vaultkv.MaxOperationTime)
	cfg.RootCAs = cfg.RootCAs.Clone()
	cfg.LeasePublicKey = bytes.Clone(cfg.LeasePublicKey)
	client := openBaoBindingClient(OpenBaoBrokerConfig{RootCAs: cfg.RootCAs, Timeout: cfg.Timeout})
	client.Transport.(*http.Transport).TLSClientConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
			sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != cfg.ServerSPKISHA256 {
			return dborderowner.ErrUnavailable
		}
		return nil
	}
	return &OpenBaoBindingEnrollmentReader{cfg: cfg, origin: *origin, client: client}, nil
}

// OpenBaoBindingEnrollmentLeaseProofBody gives the installation signatory the
// domain-separated Ed25519 message. Signing is reserved to the authority that
// guarantees the generation cannot be changed before ValidUntil.
func OpenBaoBindingEnrollmentLeaseProofBody(lease OpenBaoBindingEnrollmentLease) ([]byte, error) {
	lease.IssuedAt, lease.ValidUntil = lease.IssuedAt.UTC(), lease.ValidUntil.UTC()
	raw, err := json.Marshal(lease)
	if err != nil {
		return nil, dborderowner.ErrInvalid
	}
	return append([]byte("iori/database/openbao/enrollment-lease/v1\x00"), raw...), nil
}

func (r *OpenBaoBindingEnrollmentReader) readLease(ctx context.Context, query OpenBaoBindingIssuanceQuery) (OpenBaoBindingEnrollmentLease, error) {
	var none OpenBaoBindingEnrollmentLease
	claim := query.Claim
	intent := claim.Request.Intent
	order := intent.Order
	if query.Source != r.cfg.Audit || claim.Target.Vault != query.Source.Vault || order.Key.Scope != r.cfg.Scope ||
		intent.Operation != dborderowner.CreateBinding || !jwsv1.ValidJTI(claim.Request.RequestID) ||
		!jwsv1.ValidJTI(order.AttemptID) || !jwsv1.ValidJTI(order.DecisionID) || !dnsLabel.MatchString(order.Key.RequestID) ||
		!workloaddelivery.ValidMaterialDigest(intent.ProviderPlanDigest) || !workloaddelivery.ValidMaterialDigest(intent.TargetDigest) ||
		!workloaddelivery.ValidMaterialDigest(intent.PlanDigest) || !workloaddelivery.ValidMaterialDigest(intent.BindingPayloadDigest) ||
		!openBaoBrokerPrincipal.MatchString(intent.Principal) || !jwsv1.ValidJTI(intent.PrincipalUID) {
		return none, dborderowner.ErrDenied
	}
	binding, err := r.cfg.ExpectedBinding(order.Key)
	if err != nil || ctx.Err() != nil {
		return none, bindingPortError(err)
	}
	if binding != claim.Target.Binding || !bindingSourceID.MatchString(binding.SourceID) || binding.LogicalVersion != "initial" ||
		binding.Reference.Path != r.cfg.VaultPathPrefix+"/"+binding.SourceID || !validBindingCoordinate(query.Source.Vault, binding.Reference) {
		return none, dborderowner.ErrDenied
	}
	started := time.Now()
	lease, signature, err := r.cfg.ReadLease(ctx, query)
	now := time.Now()
	if err != nil || ctx.Err() != nil || lease.Query != query || lease.Generation != r.cfg.Generation || lease.ServerSPKISHA256 != r.cfg.ServerSPKISHA256 ||
		!openBaoNativeName.MatchString(lease.Role) || !openBaoNativeName.MatchString(lease.Policy) || lease.Policy == "default" || lease.Policy == "root" ||
		!freshMaterialRead(lease.IssuedAt, started, now) || !now.Before(lease.ValidUntil) || lease.ValidUntil.After(lease.IssuedAt.Add(maxOpenBaoBindingTTL)) {
		return none, dborderowner.ErrUnavailable
	}
	message, err := OpenBaoBindingEnrollmentLeaseProofBody(lease)
	if err != nil || !ed25519.Verify(r.cfg.LeasePublicKey, message, signature) {
		return none, dborderowner.ErrUnavailable
	}
	if r.cfg.EnvironmentScoped {
		names, err := DatabaseEnrollmentNames(r.cfg.Scope, lease.Generation)
		if err != nil {
			return none, dborderowner.ErrUnavailable
		}
		name, err := names.OrderName(binding.SourceID)
		if err != nil || lease.Role != name || lease.Policy != name {
			return none, dborderowner.ErrUnavailable
		}
	}
	return lease, nil
}

// ReadRolePolicyMount performs the native role/ACL/mount leg of enrollment.
// Its result must be combined with independently verified audit evidence before
// it can be used to authorize a binding token mint.
func (r *OpenBaoBindingEnrollmentReader) ReadRolePolicyMount(ctx context.Context, query OpenBaoBindingIssuanceQuery) (OpenBaoBindingEnrollmentReadback, error) {
	var none OpenBaoBindingEnrollmentReadback
	if r == nil || ctx == nil || ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, r.cfg.Timeout)
	defer cancel()
	lease, err := r.readLease(ctx, query)
	if err != nil {
		return none, err
	}
	ctx, cancelLease := context.WithDeadline(ctx, lease.ValidUntil)
	defer cancelLease()

	usedTokens := make(map[[sha256.Size]byte]bool, 5)
	read := func(path, namespace string) map[string]any {
		started := time.Now()
		credential, err := r.cfg.ReadCredential(ctx, lease, path)
		if err != nil || ctx.Err() != nil || credential.Path != path || credential.Namespace != namespace ||
			!time.Now().Before(credential.ExpiresAt) || credential.ExpiresAt.After(started.Add(maxOpenBaoBindingTTL)) ||
			len(credential.Token) > maxOpenBaoBindingToken || !openBaoBindingToken.MatchString(credential.Token) {
			return nil
		}
		token := sha256.Sum256([]byte(credential.Token))
		if usedTokens[token] {
			return nil
		}
		usedTokens[token] = true
		return r.readNative(ctx, credential)
	}
	namespace := query.Source.Vault.Namespace
	var pin databaseidentity.OpenBaoEnrollment
	if r.cfg.EnvironmentScoped {
		pin.Generation, pin.NamespaceID = openBaoDatabaseNamespacePins(read(openBaoDatabaseNamespacePath(namespace), databaseidentity.OpenBaoParentNamespace), namespace)
		if pin.Generation != lease.Generation || pin.NamespaceID != query.Source.NamespaceID {
			return none, dborderowner.ErrUnavailable
		}
	}
	if !matchesOpenBaoEnrollmentRole(read("auth/token/roles/"+lease.Role, namespace), lease) ||
		!matchesOpenBaoEnrollmentPolicy(read("sys/policies/acl/"+lease.Policy, namespace), lease) {
		return none, dborderowner.ErrUnavailable
	}
	mount := read("sys/mounts/"+query.Source.Vault.KVMount, namespace)
	if !matchesOpenBaoEnrollmentMount(mount, query.Source) {
		return none, dborderowner.ErrUnavailable
	}
	if r.cfg.EnvironmentScoped {
		generation, id := openBaoDatabaseNamespacePins(read(openBaoDatabaseNamespacePath(namespace), databaseidentity.OpenBaoParentNamespace), namespace)
		pin.MountAccessor, _ = mount["accessor"].(string)
		if generation != pin.Generation || id != pin.NamespaceID || mount["local"] != false ||
			!matchesOpenBaoEnrollment(r.cfg.Scope, query.Source, true, pin) {
			return none, dborderowner.ErrUnavailable
		}
	}
	measured := time.Now()
	if ctx.Err() != nil || !measured.Before(lease.ValidUntil) {
		return none, dborderowner.ErrUnavailable
	}
	return OpenBaoBindingEnrollmentReadback{Lease: lease, Enrollment: pin, MeasuredAt: measured}, nil
}

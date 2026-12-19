// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

type OpenBaoCurrentRole struct {
	Principal string
	UID       string
}

// OpenBaoCurrentSource proves the installed route reaches an active OpenBao
// instance with the current namespace, mount, audit device and salt epoch.
// The trusted attestor independently binds these to the TLS server key and
// uses the observer's clock for this particular operation.
type OpenBaoCurrentSource struct {
	Audit      OpenBaoAuditSource
	ServerSPKI [sha256.Size]byte
	Enrollment databaseidentity.OpenBaoEnrollment `json:",omitzero"`
	MeasuredAt time.Time
	ExpiresAt  time.Time
}

type OpenBaoCurrentProbe string

const (
	OpenBaoMetadataBefore OpenBaoCurrentProbe = "metadata-before"
	OpenBaoVersionOne     OpenBaoCurrentProbe = "values-version-1"
	OpenBaoMetadataAfter  OpenBaoCurrentProbe = "metadata-after"
)

// OpenBaoCurrentAccess identifies one exact native GET. The credential
// authority must issue a fresh one-use token with only read on Path. OpenBao
// grants a path rather than a KV version. The reader pins Version itself.
type OpenBaoCurrentAccess struct {
	Query         OpenBaoBindingReadQuery
	ObservationID string
	Role          OpenBaoCurrentRole
	Probe         OpenBaoCurrentProbe
	Path          string
	Version       string
}

type OpenBaoCurrentCredential struct {
	Access    OpenBaoCurrentAccess
	Token     string `json:"-"`
	ExpiresAt time.Time
}

func (OpenBaoCurrentCredential) String() string     { return "[OpenBao current credential redacted]" }
func (c OpenBaoCurrentCredential) GoString() string { return c.String() }

type IssueOpenBaoCurrentCredential func(context.Context, OpenBaoCurrentAccess) (OpenBaoCurrentCredential, error)

type OpenBaoCurrentHashQuery struct {
	Read          OpenBaoBindingReadQuery
	ObservationID string
	Role          OpenBaoCurrentRole
}

// OpenBaoCurrentHashInput goes only to the independently authorized audit
// hashing capability for a verified binding. In-process delegation keeps the
// input within that trusted authority. The reader does not hold a sys token.
type OpenBaoCurrentHashInput struct {
	Query       OpenBaoCurrentHashQuery
	CreatedTime string `json:"-"`
	CA          string `json:"-"`
	DSN         string `json:"-"`
}

func (OpenBaoCurrentHashInput) String() string     { return "[OpenBao audit hash input redacted]" }
func (i OpenBaoCurrentHashInput) GoString() string { return i.String() }

type OpenBaoCurrentHashes struct {
	Query           OpenBaoCurrentHashQuery
	CreatedTimeHash string
	CAHash          string
	DSNHash         string
	MeasuredAt      time.Time
	ExpiresAt       time.Time
}

// OpenBaoCurrentConfig enrolls independent active mount, read authority and
// audit hashing ports. A successful invocation discloses no native credential.
// The CNPG authority verifies fresh native material and live PostgreSQL login.
// ResolvePlan and ExpectedBinding read the approved immutable provider facts.
type OpenBaoCurrentConfig struct {
	Scope             dborderowner.Scope
	Audit             OpenBaoAuditSource
	VaultPathPrefix   string
	EnvironmentScoped bool
	RootCAs           *x509.CertPool
	Timeout           time.Duration
	Broker            OpenBaoBrokerIdentity
	FingerprintKeyID  string
	FingerprintKey    [sha256.Size]byte `json:"-"`
	ValuesRole        OpenBaoCurrentRole
	MetadataRole      OpenBaoCurrentRole
	AuditHashRole     OpenBaoCurrentRole
	ExpectedBinding   func(dborderowner.Key) (dborderowner.Binding, error)
	ResolvePlan       func(context.Context, dborderowner.EffectOrder) (dborderowner.EffectPlan, error)
	AttestSource      func(context.Context, OpenBaoAuditSource) (OpenBaoCurrentSource, error)
	IssueValues       IssueOpenBaoCurrentCredential
	IssueMetadata     IssueOpenBaoCurrentCredential
	HashAudit         func(context.Context, OpenBaoCurrentHashInput) (OpenBaoCurrentHashes, error)
	Material          *CNPGMaterialAuthority
}

type readApprovedOpenBaoMaterial func(context.Context, dborderowner.EffectOrder, string) (OpenBaoBindingValues, CNPGMaterialSourceProof, error)

type openBaoCurrentReader struct {
	cfg          OpenBaoCurrentConfig
	origin       url.URL
	binding      OpenBaoBroker
	readMaterial readApprovedOpenBaoMaterial
}

// NewOpenBaoCurrentBindingReader constructs the observer's exact ReadCurrent
// port using the independent active OpenBao and CNPG authorities.
func NewOpenBaoCurrentBindingReader(cfg OpenBaoCurrentConfig) (func(context.Context, OpenBaoBindingReadQuery) (OpenBaoBindingRead, error), error) {
	if cfg.Material == nil || cfg.Material.cfg.Namespace.Scope != cfg.Scope {
		return nil, dborderowner.ErrInvalid
	}
	return newOpenBaoCurrentBindingReader(cfg, cfg.Material.read)
}

func newOpenBaoCurrentBindingReader(cfg OpenBaoCurrentConfig, readMaterial readApprovedOpenBaoMaterial) (
	func(context.Context, OpenBaoBindingReadQuery) (OpenBaoBindingRead, error), error,
) {
	vault := cfg.Audit.Vault
	origin, err := ioriclient.NormalizeOrigin(vault.Origin)
	mount, _, _ := strings.Cut(vault.KVMount+"/data/", "/data/")
	mountFirst, _, _ := strings.Cut(mount, "/")
	dataPrefix := mount + "/data/"
	probe := workloaddelivery.Reference{Path: cfg.VaultPathPrefix + "/db-" + strings.Repeat("0", 64), Version: "1"}
	if err != nil || origin != vault.Origin || vault.Validate() != nil || vault.AuthMode != vaultkv.AuthProtectedOAuth ||
		mount != vault.KVMount || mountFirst == "identity" || mountFirst == "cubbyhole" ||
		!strings.HasPrefix(cfg.VaultPathPrefix, dataPrefix) || len(cfg.VaultPathPrefix) <= len(dataPrefix) || !validBindingCoordinate(vault, probe) ||
		!validBindingScope(cfg.Scope) || !jwsv1.ValidID(cfg.FingerprintKeyID) || cfg.FingerprintKey == ([sha256.Size]byte{}) ||
		(cfg.EnvironmentScoped && vault.Namespace != openBaoEnvironmentNamespace(cfg.Scope)) ||
		!jwsv1.ValidID(cfg.Audit.DeviceID) || !jwsv1.ValidJTI(cfg.Audit.DeviceEpoch) || !jwsv1.ValidID(cfg.Audit.MountAccessor) ||
		!jwsv1.ValidID(cfg.Audit.NamespaceID) || (vault.Namespace == "") != (cfg.Audit.NamespaceID == "root") ||
		cfg.RootCAs == nil || cfg.RootCAs.Equal(x509.NewCertPool()) || cfg.Timeout <= 0 || !distinctOpenBaoCurrentRoles(cfg) ||
		cfg.ExpectedBinding == nil || cfg.ResolvePlan == nil || cfg.AttestSource == nil || cfg.IssueValues == nil ||
		cfg.IssueMetadata == nil || cfg.HashAudit == nil || readMaterial == nil {
		return nil, dborderowner.ErrInvalid
	}
	parsed, err := url.Parse(origin)
	if err != nil {
		return nil, dborderowner.ErrInvalid
	}
	cfg.Timeout = min(cfg.Timeout, vaultkv.MaxOperationTime)
	cfg.RootCAs = cfg.RootCAs.Clone()
	r := openBaoCurrentReader{cfg: cfg, origin: *parsed, binding: OpenBaoBroker{config: OpenBaoBrokerConfig{Scope: cfg.Scope,
		Vault: vault, VaultPathPrefix: cfg.VaultPathPrefix, Identity: cfg.Broker, FingerprintKeyID: cfg.FingerprintKeyID,
		FingerprintKey: cfg.FingerprintKey, ExpectedBinding: cfg.ExpectedBinding}}, readMaterial: readMaterial}
	return r.read, nil
}

func distinctOpenBaoCurrentRoles(cfg OpenBaoCurrentConfig) bool {
	roles := []OpenBaoCurrentRole{
		{Principal: cfg.Broker.Principal, UID: cfg.Broker.UID}, cfg.ValuesRole, cfg.MetadataRole, cfg.AuditHashRole,
	}
	names := make(map[string]bool, len(roles))
	uids := make(map[string]bool, len(roles))
	for _, role := range roles {
		if !openBaoBrokerPrincipal.MatchString(role.Principal) || !jwsv1.ValidJTI(role.UID) || names[role.Principal] || uids[role.UID] {
			return false
		}
		names[role.Principal], uids[role.UID] = true, true
	}
	return true
}

func (r *openBaoCurrentReader) read(ctx context.Context, query OpenBaoBindingReadQuery) (OpenBaoBindingRead, error) {
	var none OpenBaoBindingRead
	ctx, cancel := context.WithTimeout(ctx, r.cfg.Timeout)
	defer cancel()
	if ctx.Err() != nil || query.Source != r.cfg.Audit || query.FingerprintKeyID != r.cfg.FingerprintKeyID {
		return none, ErrUnresolvedOpenBaoBinding
	}
	target, descriptor, err := r.binding.prepare(query.Order)
	if err != nil || ctx.Err() != nil || target != query.Target {
		return none, ErrUnresolvedOpenBaoBinding
	}
	plan, err := r.cfg.ResolvePlan(ctx, query.Order)
	if err != nil || ctx.Err() != nil || plan.Order != query.Order || !slices.Contains(plan.Operations, descriptor) {
		return none, ErrUnresolvedOpenBaoBinding
	}
	providerPlan, err := dborderowner.CanonicalEffectPlanDigest(plan)
	if err != nil {
		return none, ErrUnresolvedOpenBaoBinding
	}
	observationID, err := uuid.NewRandom()
	if err != nil {
		return none, ErrUnresolvedOpenBaoBinding
	}
	source, ok := r.attest(ctx)
	if !ok {
		return none, ErrUnresolvedOpenBaoBinding
	}
	ctx, cancelSource := context.WithDeadline(ctx, source.ExpiresAt)
	defer cancelSource()
	probe := r.probes(query, observationID.String(), source.ServerSPKI)
	before, firstID, err := probe.readMetadata(ctx, OpenBaoMetadataBefore)
	if err != nil {
		return none, ErrUnresolvedOpenBaoBinding
	}
	physical, values, valuesID, err := probe.readValues(ctx)
	if err != nil || firstID == valuesID || physical != before.VersionCreated {
		return none, ErrUnresolvedOpenBaoBinding
	}
	payload, native, err := r.verifyMaterial(ctx, query.Order, providerPlan, descriptor.TargetDigest, values)
	if err != nil {
		return none, ErrUnresolvedOpenBaoBinding
	}
	hashQuery := OpenBaoCurrentHashQuery{Read: query, ObservationID: observationID.String(), Role: r.cfg.AuditHashRole}
	started := time.Now()
	hashes, err := r.cfg.HashAudit(ctx, OpenBaoCurrentHashInput{Query: hashQuery, CreatedTime: physical, CA: values.CA, DSN: values.DSN})
	if err != nil || ctx.Err() != nil || hashes.Query != hashQuery || !freshOpenBaoCurrentProof(hashes.MeasuredAt, hashes.ExpiresAt, started) ||
		!auditHMAC(hashes.CreatedTimeHash) || !auditHMAC(hashes.CAHash) || !auditHMAC(hashes.DSNHash) {
		return none, ErrUnresolvedOpenBaoBinding
	}
	after, finalID, err := probe.readMetadata(ctx, OpenBaoMetadataAfter)
	measuredAt := time.Now()
	if err != nil || finalID == firstID || finalID == valuesID || after != before {
		return none, ErrUnresolvedOpenBaoBinding
	}
	currentSource, ok := r.attest(ctx)
	now := time.Now()
	until := earlierOpenBaoTime(earlierOpenBaoTime(source.ExpiresAt, currentSource.ExpiresAt), earlierOpenBaoTime(hashes.ExpiresAt, native.ValidUntil))
	if !ok || source.ServerSPKI != currentSource.ServerSPKI || source.Enrollment != currentSource.Enrollment || ctx.Err() != nil || !now.Before(until) {
		return none, ErrUnresolvedOpenBaoBinding
	}
	createdAt := auditTime(physical)
	if createdAt.After(measuredAt) {
		return none, ErrUnresolvedOpenBaoBinding
	}
	if !r.cfg.EnvironmentScoped {
		until = time.Time{}
	}
	return OpenBaoBindingRead{Query: query, Version: "1", CurrentVersion: "1", CredentialsVerified: true,
		PayloadDigest: payload, CreatedTimeHash: hashes.CreatedTimeHash, CAHash: hashes.CAHash, DSNHash: hashes.DSNHash,
		CreatedAt: createdAt.UTC(), MeasuredAt: measuredAt.UTC(), Enrollment: currentSource.Enrollment, ValidUntil: until.UTC()}, nil
}

func (r *openBaoCurrentReader) attest(ctx context.Context) (OpenBaoCurrentSource, bool) {
	started := time.Now()
	proof, err := r.cfg.AttestSource(ctx, r.cfg.Audit)
	ok := err == nil && ctx.Err() == nil && proof.Audit == r.cfg.Audit && proof.ServerSPKI != ([sha256.Size]byte{}) &&
		matchesOpenBaoEnrollment(r.cfg.Scope, proof.Audit, r.cfg.EnvironmentScoped, proof.Enrollment) &&
		freshOpenBaoCurrentProof(proof.MeasuredAt, proof.ExpiresAt, started)
	return proof, ok
}

func freshOpenBaoCurrentProof(measured, expires, started time.Time) bool {
	now := time.Now()
	return freshMaterialRead(measured, started, now) && now.Before(expires) && !expires.After(measured.Add(maxOpenBaoBindingTTL))
}

func (r *openBaoCurrentReader) verifyMaterial(ctx context.Context, order dborderowner.EffectOrder, plan, target string, values OpenBaoBindingValues) (
	string, CNPGMaterialSourceProof, error,
) {
	body, err := bindingBody(values)
	if err != nil {
		return "", CNPGMaterialSourceProof{}, ErrUnresolvedOpenBaoBinding
	}
	defer clear(body)
	started := time.Now()
	approved, proof, err := r.readMaterial(ctx, order, plan)
	if err != nil || ctx.Err() != nil || proof.Order != order || proof.ProviderPlanDigest != plan || proof.Namespace.Scope != order.Key.Scope ||
		!freshOpenBaoCurrentProof(proof.ObservedAt, proof.ValidUntil, started) {
		return "", CNPGMaterialSourceProof{}, ErrUnresolvedOpenBaoBinding
	}
	expected, err := bindingBody(approved)
	if err != nil {
		return "", CNPGMaterialSourceProof{}, ErrUnresolvedOpenBaoBinding
	}
	defer clear(expected)
	observed := r.binding.payloadDigest(target, body)
	if subtle.ConstantTimeCompare([]byte(observed), []byte(r.binding.payloadDigest(target, expected))) != 1 {
		return "", CNPGMaterialSourceProof{}, ErrUnresolvedOpenBaoBinding
	}
	return observed, proof, nil
}

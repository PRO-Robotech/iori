// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// ErrUnresolvedOpenBaoBinding means the original dispatch has no proven outcome.
var ErrUnresolvedOpenBaoBinding = fmt.Errorf("%w: OpenBao binding evidence unresolved", dborderowner.ErrUnavailable)

// OpenBaoAuditSource identifies one authenticated audit device and its salt
// epoch. A disabled and re-enabled device, or a replacement KV mount, has a
// different identity even if it uses the same paths.
type OpenBaoAuditSource struct {
	Vault         vaultkv.Endpoint
	DeviceID      string
	DeviceEpoch   string
	NamespaceID   string
	MountAccessor string
}

type OpenBaoBindingIssuanceQuery struct {
	Source OpenBaoAuditSource
	Claim  OpenBaoBindingClaim
}

// OpenBaoBindingIssuance comes from the credential authority's independent,
// immutable issuance record. That authority must verify issuance of a unique
// one-use native token with create-only rights on the exact enrolled path and
// persist this association before releasing the token to the broker. The two
// hashes use the installed audit device's salt. No raw accessor or token is
// needed by the observer.
type OpenBaoBindingIssuance struct {
	Query             OpenBaoBindingIssuanceQuery
	Enrollment        databaseidentity.OpenBaoEnrollment `json:",omitzero"`
	PermitID          string
	PermitProofDigest string
	AccessorHash      string
	CorrelationHash   string
	IssuedAt          time.Time
	ExpiresAt         time.Time
}

type OpenBaoBindingAuditQuery struct {
	Source          OpenBaoAuditSource
	Target          OpenBaoBindingTarget
	BrokerRequestID string
	AccessorHash    string
	CorrelationHash string
}

// OpenBaoBindingAuditBatch comes from the authenticated device. Scan both
// selectors and all records for the resulting native request IDs, including
// errors, duplicate and conflicting records. Complete requires a gap-free
// query. The reader must bound IO and preserve device order and the verified
// evidence fields in the selected JSON records.
type OpenBaoBindingAuditBatch struct {
	Source   OpenBaoAuditSource
	Complete bool
	Records  [][]byte
}

type OpenBaoBindingReadQuery struct {
	Source           OpenBaoAuditSource
	Target           OpenBaoBindingTarget
	Order            dborderowner.EffectOrder
	FingerprintKeyID string
}

// OpenBaoBindingRead comes from the active origin and separately scoped read
// authority. The reader explicitly reads version 1 and checks that it is the
// current version of the same stored generation as the value read.
// CredentialsVerified means the reader verified the actual database
// credentials for Query.Order and recomputed PayloadDigest with the broker's
// pinned HMAC key. The reader hashes the version metadata and values using
// Query.Source's audit device. MeasuredAt records this read in the observer's
// clock. Raw values remain at the read authority.
type OpenBaoBindingRead struct {
	Query               OpenBaoBindingReadQuery
	Enrollment          databaseidentity.OpenBaoEnrollment `json:",omitzero"`
	ValidUntil          time.Time                          `json:",omitzero"`
	Version             string
	CurrentVersion      string
	DeletionTime        time.Time
	Destroyed           bool
	CredentialsVerified bool
	PayloadDigest       string
	NativeAuditReadID   string
	CreatedTimeHash     string
	CAHash              string
	DSNHash             string
	CreatedAt           time.Time
	MeasuredAt          time.Time

	PublishedMaterialDigest string `json:",omitempty"`
}

// OpenBaoBindingObserverConfig supplies independently enrolled authority ports.
// ResolvePlan supplies the approved frozen plan even for a draining order.
// ReadDispatch returns WAL-confirmed history. ReadIssuance cannot be
// implemented by trusting the caller's request header or the audit accessor
// alone. Exactly one audit port is required. The remote projection and
// ReadCurrent get their source identity from their own authenticated
// connection. AuditClockUncertainty is a conservative bound on
// skew relative to the WAL clock and to the observer. Zero requires a common
// trusted clock. The two times are compared only after applying the bound.
type OpenBaoBindingObserverConfig struct {
	Scope                 dborderowner.Scope
	Audit                 OpenBaoAuditSource
	VaultPathPrefix       string
	EnvironmentScoped     bool
	Identity              OpenBaoBrokerIdentity
	FingerprintKeyID      string
	Timeout               time.Duration
	AuditClockUncertainty time.Duration
	ExpectedBinding       func(dborderowner.Key) (dborderowner.Binding, error)
	ResolvePlan           func(context.Context, dborderowner.EffectOrder) (dborderowner.EffectPlan, error)
	ReadDispatch          func(context.Context, dborderowner.EffectOrder, dborderowner.EffectOperation) (dborderowner.EffectRecord, error)
	ReadIssuance          func(context.Context, OpenBaoBindingIssuanceQuery) (OpenBaoBindingIssuance, error)
	ReadAudit             func(context.Context, OpenBaoBindingAuditQuery) (OpenBaoBindingAuditBatch, error)
	ReadAuditProjection   func(context.Context, OpenBaoAuditProjectionQuery) (OpenBaoAuditProjectionFacts, error)
	ReadCurrent           func(context.Context, OpenBaoBindingReadQuery) (OpenBaoBindingRead, error)
}

type OpenBaoBindingObserver struct {
	cfg OpenBaoBindingObserverConfig
}

// OpenBaoBindingObservation is a positive correlation for an already
// dispatched write. It contains no native token, accessor or credential value.
type OpenBaoBindingObservation struct {
	Outcome         dborderowner.EffectOutcome
	Enrollment      databaseidentity.OpenBaoEnrollment `json:",omitzero"`
	ValidUntil      time.Time                          `json:",omitzero"`
	NativeRequestID string
	Version         string
	CreatedAt       time.Time
	MeasuredAt      time.Time
}

func NewOpenBaoBindingObserver(cfg OpenBaoBindingObserverConfig) (*OpenBaoBindingObserver, error) {
	vault := cfg.Audit.Vault
	origin, err := ioriclient.NormalizeOrigin(vault.Origin)
	mount, _, _ := strings.Cut(vault.KVMount+"/data/", "/data/")
	mountFirst, _, _ := strings.Cut(mount, "/")
	dataPrefix := mount + "/data/"
	ref := workloaddelivery.Reference{Path: cfg.VaultPathPrefix + "/db-" + strings.Repeat("0", 64), Version: "1"}
	if err != nil || origin != vault.Origin || vault.Validate() != nil || vault.AuthMode != vaultkv.AuthProtectedOAuth ||
		mount != vault.KVMount || mountFirst == "identity" || mountFirst == "cubbyhole" ||
		!strings.HasPrefix(cfg.VaultPathPrefix, dataPrefix) || len(cfg.VaultPathPrefix) <= len(dataPrefix) || !validBindingCoordinate(vault, ref) ||
		!validBindingScope(cfg.Scope) || !openBaoBrokerPrincipal.MatchString(cfg.Identity.Principal) || !jwsv1.ValidJTI(cfg.Identity.UID) ||
		(cfg.EnvironmentScoped && vault.Namespace != openBaoEnvironmentNamespace(cfg.Scope)) ||
		!jwsv1.ValidID(cfg.FingerprintKeyID) || !validOpenBaoBindingAudit(cfg.Audit) ||
		cfg.Timeout <= 0 || cfg.AuditClockUncertainty < 0 || cfg.ExpectedBinding == nil || cfg.ResolvePlan == nil || cfg.ReadDispatch == nil ||
		cfg.ReadIssuance == nil || (cfg.ReadAudit == nil) == (cfg.ReadAuditProjection == nil) || cfg.ReadCurrent == nil ||
		(cfg.ReadAuditProjection != nil && (!cfg.EnvironmentScoped || cfg.AuditClockUncertainty >= maxOpenBaoBindingTTL/2)) {
		return nil, dborderowner.ErrInvalid
	}
	cfg.Timeout = min(cfg.Timeout, vaultkv.MaxOperationTime)
	return &OpenBaoBindingObserver{cfg}, nil
}

// ObserveApplied correlates a single successful native CAS0 write, its exact
// one-use dispatcher credential and an independent current read of version 1.
// A partial pair, failed write, or existing value remains unresolved. A
// successful correlation can follow the broker's timeout. Resolve and
// publication remain separate authorized operations.
func (o *OpenBaoBindingObserver) ObserveApplied(ctx context.Context, order dborderowner.EffectOrder) (OpenBaoBindingObservation, error) {
	var result OpenBaoBindingObservation
	if o == nil || ctx.Err() != nil {
		return result, ErrUnresolvedOpenBaoBinding
	}
	ctx, cancel := context.WithTimeout(ctx, o.cfg.Timeout)
	defer cancel()
	// Reuse the broker's pure route and template derivation with only the
	// enrolled descriptive inputs. The observer holds no write or signing port.
	describer := OpenBaoBroker{config: OpenBaoBrokerConfig{Scope: o.cfg.Scope, Vault: o.cfg.Audit.Vault,
		VaultPathPrefix: o.cfg.VaultPathPrefix, Identity: o.cfg.Identity, FingerprintKeyID: o.cfg.FingerprintKeyID,
		ExpectedBinding: o.cfg.ExpectedBinding}}
	target, descriptor, err := describer.prepare(order)
	if err != nil || ctx.Err() != nil {
		return result, ErrUnresolvedOpenBaoBinding
	}
	plan, err := o.cfg.ResolvePlan(ctx, order)
	if err != nil || ctx.Err() != nil || plan.Order != order || !slices.Contains(plan.Operations, descriptor) {
		return result, ErrUnresolvedOpenBaoBinding
	}
	planDigest, err := dborderowner.CanonicalEffectPlanDigest(plan)
	if err != nil || ctx.Err() != nil {
		return result, ErrUnresolvedOpenBaoBinding
	}
	record, err := o.cfg.ReadDispatch(ctx, order, dborderowner.CreateBinding)
	dispatch := record.Dispatch
	intent := dispatch.Permit.Intent
	if err != nil || ctx.Err() != nil || !matchesBindingDispatch(dispatch, order, descriptor, planDigest, time.Now()) {
		return result, ErrUnresolvedOpenBaoBinding
	}
	claim := OpenBaoBindingClaim{Target: target, Request: dborderowner.EffectRequest{Intent: intent, RequestID: dispatch.RequestID}}
	issuanceQuery := OpenBaoBindingIssuanceQuery{Claim: claim, Source: o.cfg.Audit}
	issuance, err := o.cfg.ReadIssuance(ctx, issuanceQuery)
	if err != nil || ctx.Err() != nil || issuance.Query != issuanceQuery || issuance.PermitID != dispatch.Permit.ID ||
		!matchesOpenBaoEnrollment(o.cfg.Scope, o.cfg.Audit, o.cfg.EnvironmentScoped, issuance.Enrollment) ||
		issuance.PermitProofDigest != dispatch.ProofDigest || !auditHMAC(issuance.AccessorHash) ||
		!auditHMAC(issuance.CorrelationHash) || !bindingIssuanceTime(issuance, dispatch) {
		return result, ErrUnresolvedOpenBaoBinding
	}
	auditQuery := OpenBaoBindingAuditQuery{Target: target, Source: o.cfg.Audit, BrokerRequestID: dispatch.RequestID,
		AccessorHash: issuance.AccessorHash, CorrelationHash: issuance.CorrelationHash}
	audit, ok := o.readAudit(ctx, auditQuery, dispatch, issuance)
	if !ok || ctx.Err() != nil {
		return result, ErrUnresolvedOpenBaoBinding
	}
	readQuery := OpenBaoBindingReadQuery{Source: o.cfg.Audit, Target: target, Order: order, FingerprintKeyID: o.cfg.FingerprintKeyID}
	started := time.Now()
	live, err := o.cfg.ReadCurrent(ctx, readQuery)
	checkedAt := time.Now()
	if err != nil || ctx.Err() != nil || live.Query != readQuery || live.Enrollment != issuance.Enrollment ||
		(o.cfg.EnvironmentScoped && (!checkedAt.Before(live.ValidUntil) || live.ValidUntil.After(live.MeasuredAt.Add(maxOpenBaoBindingTTL)))) ||
		(!o.cfg.EnvironmentScoped && live.PublishedMaterialDigest != "") ||
		!matchesBindingRead(live, audit, intent, started, checkedAt, o.cfg.AuditClockUncertainty) {
		return result, ErrUnresolvedOpenBaoBinding
	}
	outcome := bindingAppliedOutcome(dispatch, auditQuery, audit, live)
	if record.Resolution != nil && record.Resolution.Outcome != outcome {
		return result, ErrUnresolvedOpenBaoBinding
	}
	return OpenBaoBindingObservation{Outcome: outcome, NativeRequestID: audit.id, Version: "1", Enrollment: live.Enrollment,
		CreatedAt: live.CreatedAt.UTC(), MeasuredAt: live.MeasuredAt.UTC(), ValidUntil: live.ValidUntil.UTC()}, nil
}

func (o *OpenBaoBindingObserver) readAudit(ctx context.Context, query OpenBaoBindingAuditQuery, dispatch dborderowner.EffectDispatch,
	issuance OpenBaoBindingIssuance,
) (auditedOpenBaoBinding, bool) {
	skew := o.cfg.AuditClockUncertainty
	if o.cfg.ReadAuditProjection != nil {
		projected := OpenBaoAuditProjectionQuery{Audit: query, Order: dispatch.Permit.Intent.Order, Enrollment: issuance.Enrollment,
			DispatchedAt: dispatch.ConsumedAt, WriteBefore: earlierOpenBaoTime(dispatch.Permit.ExpiresAt, issuance.ExpiresAt)}
		facts, err := o.cfg.ReadAuditProjection(ctx, projected)
		if err != nil || ctx.Err() != nil {
			return auditedOpenBaoBinding{}, false
		}
		return facts.audit(projected, skew, time.Now().Add(skew))
	}
	batch, err := o.cfg.ReadAudit(ctx, query)
	if err != nil || ctx.Err() != nil || batch.Source != o.cfg.Audit || !batch.Complete {
		return auditedOpenBaoBinding{}, false
	}
	return correlateOpenBaoBindingAudit(batch.Records, query, dispatch, issuance, skew, time.Now())
}

func matchesBindingDispatch(dispatch dborderowner.EffectDispatch, order dborderowner.EffectOrder, descriptor dborderowner.EffectDescriptor,
	providerPlan string, now time.Time,
) bool {
	permit := dispatch.Permit
	intent := permit.Intent
	return intent.Order == order && intent.Operation == dborderowner.CreateBinding && intent.ProviderPlanDigest == providerPlan &&
		intent.TargetDigest == descriptor.TargetDigest && intent.PlanDigest == descriptor.PlanDigest &&
		intent.Principal == descriptor.Principal && intent.PrincipalUID == descriptor.PrincipalUID &&
		workloaddelivery.ValidMaterialDigest(intent.BindingPayloadDigest) && workloaddelivery.ValidMaterialDigest(dispatch.ProofDigest) &&
		jwsv1.ValidJTI(permit.ID) && jwsv1.ValidJTI(dispatch.RequestID) && permit.RequestID == dispatch.RequestID &&
		!dispatch.ConsumedAt.IsZero() && !dispatch.ConsumedAt.After(now) && dispatch.ConsumedAt.Before(permit.ExpiresAt) &&
		permit.ExpiresAt.Equal(permit.ExpiresAt.Truncate(time.Microsecond))
}

func bindingIssuanceTime(issuance OpenBaoBindingIssuance, dispatch dborderowner.EffectDispatch) bool {
	return !issuance.IssuedAt.IsZero() && !issuance.IssuedAt.After(dispatch.ConsumedAt) &&
		dispatch.ConsumedAt.Before(issuance.ExpiresAt) && !issuance.ExpiresAt.After(issuance.IssuedAt.Add(maxOpenBaoBindingTTL))
}

func matchesBindingRead(live OpenBaoBindingRead, audit auditedOpenBaoBinding, intent dborderowner.EffectIntent,
	started, checkedAt time.Time, skew time.Duration,
) bool {
	createdMatches := auditHMAC(audit.created.hash) && live.CreatedTimeHash == audit.created.hash
	if !audit.created.at.IsZero() {
		nativeRead := live.CreatedTimeHash == "" && live.NativeAuditReadID != audit.id &&
			openBaoRequestID.MatchString(live.NativeAuditReadID) && live.NativeAuditReadID != "00000000-0000-0000-0000-000000000000"
		createdMatches = live.CreatedAt.Equal(audit.created.at) && (auditHMAC(live.CreatedTimeHash) || nativeRead)
	}
	return live.Version == "1" && live.CurrentVersion == "1" && live.DeletionTime.IsZero() && !live.Destroyed && live.CredentialsVerified &&
		live.PayloadDigest == intent.BindingPayloadDigest && createdMatches &&
		(live.PublishedMaterialDigest == "" || workloaddelivery.ValidMaterialDigest(live.PublishedMaterialDigest)) &&
		live.CAHash == audit.caHash && live.DSNHash == audit.dsnHash &&
		!live.MeasuredAt.Before(started) && !live.MeasuredAt.After(checkedAt) &&
		!live.CreatedAt.IsZero() && !live.CreatedAt.Before(audit.requestedAt.Add(-skew)) &&
		!live.CreatedAt.After(audit.completedAt.Add(skew)) && !live.CreatedAt.After(live.MeasuredAt)
}

func bindingAppliedOutcome(dispatch dborderowner.EffectDispatch, query OpenBaoBindingAuditQuery, audit auditedOpenBaoBinding,
	live OpenBaoBindingRead,
) dborderowner.EffectOutcome {
	source := query.Source
	fields := []string{source.DeviceID, source.DeviceEpoch, source.NamespaceID, source.MountAccessor,
		query.AccessorHash, query.CorrelationHash, audit.id, audit.requestedAt.UTC().Format(time.RFC3339Nano),
		audit.completedAt.UTC().Format(time.RFC3339Nano), live.CreatedAt.UTC().Format(time.RFC3339Nano),
		live.CreatedTimeHash, audit.caHash, audit.dsnHash, live.Version, dispatch.RequestID, dispatch.Permit.ID, dispatch.ProofDigest,
		dispatch.Permit.Intent.TargetDigest, dispatch.Permit.Intent.ProviderPlanDigest, dispatch.Permit.Intent.BindingPayloadDigest}
	if pin := live.Enrollment; pin != (databaseidentity.OpenBaoEnrollment{}) {
		fields = append(fields, pin.Generation, pin.NamespaceID, pin.MountAccessor)
	}
	witness, _ := json.Marshal(fields)
	return dborderowner.EffectOutcome{Intent: dispatch.Permit.Intent, PermitID: dispatch.Permit.ID, RequestID: dispatch.RequestID,
		Disposition: dborderowner.EffectApplied, NativeDigest: domainDigest("iori/database/openbao/initial-applied/v1", witness),
		PublishedMaterialDigest: live.PublishedMaterialDigest}
}

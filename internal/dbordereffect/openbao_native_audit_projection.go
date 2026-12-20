// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"encoding/json"
	"os"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const (
	OpenBaoAuditJournalMount = "/bao/audit"
	OpenBaoAuditJournalDir   = "private"
	OpenBaoAuditJournalName  = "events.jsonl"
	OpenBaoAuditJournalPath  = OpenBaoAuditJournalMount + "/" + OpenBaoAuditJournalDir + "/" + OpenBaoAuditJournalName

	OpenBaoAuditProjectionVersion = 1
	OpenBaoAuditProjectionLimit   = 8 << 10
	OpenBaoAuditProjectionTimeout = vaultkv.MaxOperationTime
)

// OpenBaoAuditProjectionPolicy enrolls the installation and the physical
// file device. Namespace paths and binding IDs are derived per order. The
// service reader supplies the native namespace and mount IDs from issuance.
type OpenBaoAuditProjectionPolicy struct {
	InstallationID   string
	Vault            vaultkv.Endpoint // Root coordinates, with no namespace.
	DeviceID         string
	DeviceEpoch      string
	VaultPathPrefix  string
	ClockUncertainty time.Duration
}

func (p OpenBaoAuditProjectionPolicy) Valid() bool {
	root := OpenBaoAuditSource{Vault: p.Vault, DeviceID: p.DeviceID, DeviceEpoch: p.DeviceEpoch, NamespaceID: "root", MountAccessor: "kv_projection"}
	return jwsv1.ValidID(p.InstallationID) && validOpenBaoBindingAudit(root) && validOpenBaoAuditPrefix(root, p.VaultPathPrefix) &&
		p.ClockUncertainty >= 0 && p.ClockUncertainty < maxOpenBaoBindingTTL/2
}

// OpenBaoAuditProjectionQuery carries the exact durable dispatch and verified
// issuance window. The request must begin during that window. The response may
// complete later, and must be visible at the fresh cut of the same journal.
type OpenBaoAuditProjectionQuery struct {
	Audit        OpenBaoBindingAuditQuery           `json:"audit"`
	Order        dborderowner.EffectOrder           `json:"order"`
	Enrollment   databaseidentity.OpenBaoEnrollment `json:"enrollment"`
	DispatchedAt time.Time                          `json:"dispatchedAt"`
	WriteBefore  time.Time                          `json:"writeBefore"`
}

func (p OpenBaoAuditProjectionPolicy) Allows(q OpenBaoAuditProjectionQuery) bool {
	scope := q.Order.Key.Scope
	if scope.InstallationID != p.InstallationID || !validBindingScope(scope) || !dnsLabel.MatchString(q.Order.Key.RequestID) ||
		!jwsv1.ValidJTI(q.Order.AttemptID) || !jwsv1.ValidJTI(q.Order.DecisionID) || !q.Enrollment.Valid() ||
		q.Enrollment.NamespaceID != q.Audit.Source.NamespaceID || q.Enrollment.MountAccessor != q.Audit.Source.MountAccessor ||
		q.DispatchedAt.IsZero() || !q.WriteBefore.After(q.DispatchedAt) || q.WriteBefore.Sub(q.DispatchedAt) > maxOpenBaoBindingTTL {
		return false
	}
	return p.MatchesSource(scope, q.Audit.Source) && validOpenBaoAuditCoordinates(q.Audit, p.VaultPathPrefix) &&
		q.Audit.Target.Binding.SourceID == databaseidentity.SourceID(scope.InstallationID, scope.Address.AccountID,
			scope.Address.ProjectID, scope.Address.ApplicationID, scope.Address.EnvironmentID, q.Order.Key.RequestID)
}

func (p OpenBaoAuditProjectionPolicy) MatchesSource(scope dborderowner.Scope, source OpenBaoAuditSource) bool {
	vault := p.Vault
	vault.Namespace = openBaoEnvironmentNamespace(scope)
	return scope.InstallationID == p.InstallationID && vault.Namespace != "" && source.Vault == vault && validOpenBaoBindingAudit(source) &&
		source.DeviceID == p.DeviceID && source.DeviceEpoch == p.DeviceEpoch
}

// OpenBaoAuditProjectionFacts contains the only native values used to
// corroborate CAS0 against an independent current read of KV version 1.
type OpenBaoAuditProjectionFacts struct {
	NativeRequestID string    `json:"nativeRequestId"`
	Version         string    `json:"version"`
	RequestedAt     time.Time `json:"requestedAt"`
	CompletedAt     time.Time `json:"completedAt"`
	CreatedAt       time.Time `json:"createdAt,omitzero"`
	CreatedTimeHash string    `json:"createdTimeHash,omitempty"`
	CAHash          string    `json:"caHash"`
	DSNHash         string    `json:"dsnHash"`
}

type OpenBaoAuditProjectionRequest struct {
	Version     int                         `json:"version"`
	Challenge   string                      `json:"challenge"`
	RequestedAt time.Time                   `json:"requestedAt"`
	Query       OpenBaoAuditProjectionQuery `json:"query"`
}

type OpenBaoAuditProjectionResponse struct {
	Version       int                         `json:"version"`
	Challenge     string                      `json:"challenge"`
	RequestDigest string                      `json:"requestDigest"`
	CoveredFrom   time.Time                   `json:"coveredFrom"`
	ObservedAt    time.Time                   `json:"observedAt"`
	Facts         OpenBaoAuditProjectionFacts `json:"facts"`
}

func (r OpenBaoAuditProjectionRequest) digest() string {
	raw, _ := json.Marshal(r)
	return domainDigest("iori/database/openbao/native-audit-projection/v1", raw)
}

// OpenBaoNativeAuditProjection proves coverage only for dispatches after it
// pinned the file. Restarting the reader cannot adopt evidence from an older
// reader lifetime. The operator retains the sole file sink for this epoch.
type OpenBaoNativeAuditProjection struct {
	policy        OpenBaoAuditProjectionPolicy
	source        *OpenBaoNativeAuditSource
	coveredFrom   time.Time
	initialOffset int
	mu            sync.Mutex
	challenges    map[string]time.Time
}

func NewOpenBaoNativeAuditProjection(policy OpenBaoAuditProjectionPolicy) (*OpenBaoNativeAuditProjection, error) {
	return openOpenBaoNativeAuditProjection(policy, openOpenBaoAuditJournalMount)
}

func openOpenBaoNativeAuditProjection(policy OpenBaoAuditProjectionPolicy, open func() (*os.File, error),
) (*OpenBaoNativeAuditProjection, error) {
	if !policy.Valid() {
		return nil, dborderowner.ErrInvalid
	}
	source, err := openOpenBaoAuditJournal(OpenBaoNativeAuditSourceConfig{}, open)
	if err != nil {
		return nil, err
	}
	return &OpenBaoNativeAuditProjection{policy: policy, source: source, coveredFrom: time.Now().UTC(),
		initialOffset: source.prefixSize, challenges: make(map[string]time.Time)}, nil
}

func (p *OpenBaoNativeAuditProjection) Close() error { return p.source.Close() }

// ConfirmCoverage verifies the same append-only journal before a new effect
// can dispatch a write that would have to be corroborated by this reader.
func (p *OpenBaoNativeAuditProjection) ConfirmCoverage(ctx context.Context) (time.Time, time.Time, error) {
	if p == nil || ctx == nil || ctx.Err() != nil {
		return time.Time{}, time.Time{}, dborderowner.ErrUnavailable
	}
	s := p.source
	select {
	case s.gate <- struct{}{}:
		defer func() { <-s.gate }()
	case <-ctx.Done():
		return time.Time{}, time.Time{}, dborderowner.ErrUnavailable
	}
	raw, state := s.readSnapshot(ctx)
	defer clear(raw)
	if state == nil || !s.confirmSnapshot(ctx, state, raw) {
		return time.Time{}, time.Time{}, dborderowner.ErrUnavailable
	}
	return p.coveredFrom, time.Now().UTC(), nil
}

func (p *OpenBaoNativeAuditProjection) Project(ctx context.Context, request OpenBaoAuditProjectionRequest,
) (OpenBaoAuditProjectionResponse, error) {
	var none OpenBaoAuditProjectionResponse
	if ctx == nil || ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	now := time.Now().UTC()
	q, skew := request.Query, p.policy.ClockUncertainty
	if !jwsv1.ValidJTI(request.Challenge) || request.Version != OpenBaoAuditProjectionVersion || !p.policy.Allows(q) ||
		!freshMaterialRead(request.RequestedAt, now.Add(-OpenBaoAuditProjectionTimeout-skew), now.Add(skew)) ||
		q.DispatchedAt.After(request.RequestedAt) || q.DispatchedAt.Add(-skew).Before(p.coveredFrom) ||
		!p.consumeChallenge(request.Challenge, now) {
		return none, dborderowner.ErrDenied
	}
	pair, observed, err := p.source.readPair(ctx, q.Audit, p.initialOffset)
	if err != nil {
		return none, err
	}
	ca, dsn, _ := openBaoCASZeroRequest(pair.opening.request["data"])
	_, created, _ := openBaoCASZeroResponse(pair.closing.response)
	facts := OpenBaoAuditProjectionFacts{NativeRequestID: pair.opening.id, Version: "1",
		RequestedAt: pair.opening.at.UTC(), CompletedAt: pair.closing.at.UTC(), CreatedAt: created.at.UTC(),
		CreatedTimeHash: created.hash, CAHash: ca, DSNHash: dsn}
	if _, ok := facts.audit(q, skew, observed); !ok || ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	return OpenBaoAuditProjectionResponse{Version: OpenBaoAuditProjectionVersion, Challenge: request.Challenge,
		RequestDigest: request.digest(), CoveredFrom: p.coveredFrom, ObservedAt: observed, Facts: facts}, nil
}

func (p *OpenBaoNativeAuditProjection) consumeChallenge(challenge string, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for nonce, expires := range p.challenges {
		if now.After(expires) {
			delete(p.challenges, nonce)
		}
	}
	if len(p.challenges) >= 1024 || !p.challenges[challenge].IsZero() {
		return false
	}
	p.challenges[challenge] = now.Add(OpenBaoAuditProjectionTimeout + 2*p.policy.ClockUncertainty)
	return true
}

// ReadOpenBaoAuditProjection verifies one fresh cut over the dedicated, pinned
// mTLS connection. Post must issue a single request to that authority.
func ReadOpenBaoAuditProjection(ctx context.Context, policy OpenBaoAuditProjectionPolicy, query OpenBaoAuditProjectionQuery,
	post func(context.Context, OpenBaoAuditProjectionRequest) (OpenBaoAuditProjectionResponse, error),
) (OpenBaoAuditProjectionFacts, error) {
	var none OpenBaoAuditProjectionFacts
	if ctx == nil || ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	if post == nil || !policy.Valid() || !policy.Allows(query) {
		return none, dborderowner.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, OpenBaoAuditProjectionTimeout)
	defer cancel()
	challenge, err := uuid.NewRandom()
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	query.DispatchedAt, query.WriteBefore = query.DispatchedAt.UTC(), query.WriteBefore.UTC()
	request := OpenBaoAuditProjectionRequest{Version: OpenBaoAuditProjectionVersion, Challenge: challenge.String(),
		RequestedAt: time.Now().UTC(), Query: query}
	response, err := post(ctx, request)
	finished := time.Now().UTC()
	if err != nil || ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	skew := policy.ClockUncertainty
	if response.Version != request.Version || response.Challenge != request.Challenge || response.RequestDigest != request.digest() ||
		response.CoveredFrom.IsZero() || response.CoveredFrom.After(query.DispatchedAt.Add(-skew)) ||
		response.ObservedAt.Before(response.CoveredFrom) ||
		!freshMaterialRead(response.ObservedAt, request.RequestedAt.Add(-skew), finished.Add(skew)) {
		return none, dborderowner.ErrDenied
	}
	if _, ok := response.Facts.audit(query, skew, response.ObservedAt); !ok {
		return none, dborderowner.ErrDenied
	}
	return response.Facts, nil
}

func (f OpenBaoAuditProjectionFacts) audit(q OpenBaoAuditProjectionQuery, skew time.Duration, now time.Time) (auditedOpenBaoBinding, bool) {
	if !openBaoRequestID.MatchString(f.NativeRequestID) || f.NativeRequestID == "00000000-0000-0000-0000-000000000000" ||
		f.NativeRequestID == q.Audit.BrokerRequestID || f.Version != "1" || f.RequestedAt.IsZero() || f.CompletedAt.Before(f.RequestedAt) ||
		f.RequestedAt.Add(-skew).Before(q.DispatchedAt) || !f.RequestedAt.Add(skew).Before(q.WriteBefore) || f.CompletedAt.After(now) ||
		!auditHMAC(f.CAHash) || !auditHMAC(f.DSNHash) ||
		(f.CreatedAt.IsZero() && !auditHMAC(f.CreatedTimeHash)) || (!f.CreatedAt.IsZero() && f.CreatedTimeHash != "") {
		return auditedOpenBaoBinding{}, false
	}
	return auditedOpenBaoBinding{id: f.NativeRequestID, caHash: f.CAHash, dsnHash: f.DSNHash,
		created: openBaoAuditCreation{hash: f.CreatedTimeHash, at: f.CreatedAt}, requestedAt: f.RequestedAt, completedAt: f.CompletedAt}, true
}

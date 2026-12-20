// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

// OpenBaoCurrentAuditRead selects a single native GET that the current
// binding verifier observed over the pinned OpenBao connection.
type OpenBaoCurrentAuditRead struct {
	RequestID   string    `json:"requestId"`
	ReaderUID   string    `json:"readerUid"`
	DeviceEpoch string    `json:"deviceEpoch"`
	BeganAt     time.Time `json:"beganAt"`
	ReceivedAt  time.Time `json:"receivedAt"`
}

func (r OpenBaoCurrentAuditRead) Valid() bool {
	return openBaoRequestID.MatchString(r.RequestID) && r.RequestID != "00000000-0000-0000-0000-000000000000" &&
		jwsv1.ValidJTI(r.ReaderUID) && jwsv1.ValidJTI(r.DeviceEpoch) && !r.BeganAt.IsZero() &&
		!r.ReceivedAt.Before(r.BeganAt) && r.ReceivedAt.Sub(r.BeganAt) <= dborderowner.DatabaseProviderProbeLifetime
}

type OpenBaoCurrentAuditQuery struct {
	Source     OpenBaoAuditSource
	Order      dborderowner.EffectOrder
	Target     OpenBaoBindingTarget
	Read       OpenBaoCurrentAuditRead
	ReaderRole string
}

type OpenBaoCurrentAuditResult struct {
	CreatedAt       time.Time `json:"createdAt,omitzero"`
	CreatedTimeHash string    `json:"createdTimeHash,omitempty"`
	CAHash          string    `json:"caHash"`
	DSNHash         string    `json:"dsnHash"`
	ObservedAt      time.Time `json:"observedAt"`
}

// ProjectCurrent selects the exact read response from the same append-only
// native journal used for CAS evidence. Its input and result contain no
// native credentials and provide no route to hash arbitrary input.
func (p *OpenBaoNativeAuditProjection) ProjectCurrent(ctx context.Context, q OpenBaoCurrentAuditQuery) (OpenBaoCurrentAuditResult, error) {
	var none OpenBaoCurrentAuditResult
	if p == nil || ctx == nil || ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	now := time.Now().UTC()
	scope, binding, skew := q.Order.Key.Scope, q.Target.Binding, p.policy.ClockUncertainty
	address := scope.Address
	source := databaseidentity.SourceID(scope.InstallationID, address.AccountID, address.ProjectID,
		address.ApplicationID, address.EnvironmentID, q.Order.Key.RequestID)
	if !q.Read.Valid() || !validBindingScope(scope) || !dnsLabel.MatchString(q.Order.Key.RequestID) ||
		!jwsv1.ValidJTI(q.Order.AttemptID) || !jwsv1.ValidJTI(q.Order.DecisionID) || !openBaoNativeName.MatchString(q.ReaderRole) ||
		q.Read.DeviceEpoch != q.Source.DeviceEpoch || !p.policy.MatchesSource(scope, q.Source) || q.Target.Vault != q.Source.Vault ||
		binding.SourceID != source || binding.LogicalVersion != "initial" || binding.Reference.Version != "1" ||
		binding.Reference.Path != p.policy.VaultPathPrefix+"/"+source || !validBindingCoordinate(q.Source.Vault, binding.Reference) ||
		q.Read.BeganAt.Add(-skew).Before(p.coveredFrom) || q.Read.ReceivedAt.After(now.Add(skew)) ||
		!now.Before(q.Read.ReceivedAt.Add(dborderowner.DatabaseProviderProbeLifetime)) ||
		!p.consumeChallenge(q.Read.RequestID, now) {
		return none, dborderowner.ErrDenied
	}

	s := p.source
	select {
	case s.gate <- struct{}{}:
		defer func() { <-s.gate }()
	case <-ctx.Done():
		return none, dborderowner.ErrUnavailable
	}
	raw, state := s.readSnapshot(ctx)
	defer clear(raw)
	if state == nil {
		return none, dborderowner.ErrUnavailable
	}
	facts, ok := selectOpenBaoCurrentAudit(ctx, raw, q, skew, p.initialOffset)
	if !s.confirmSnapshot(ctx, state, raw) || !ok || ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	facts.ObservedAt = time.Now().UTC()
	return facts, nil
}

func selectOpenBaoCurrentAudit(ctx context.Context, raw []byte, q OpenBaoCurrentAuditQuery, skew time.Duration,
	minimumOffset int,
) (OpenBaoCurrentAuditResult, bool) {
	var none, result OpenBaoCurrentAuditResult
	var opened, closed time.Time
	var accessor, selector string
	size := len(raw)
	id := []byte(q.Read.RequestID)
	for len(raw) != 0 {
		offset := size - len(raw)
		line, rest, terminated := bytes.Cut(raw, []byte{'\n'})
		if ctx.Err() != nil || !terminated || len(line) > maxOpenBaoBindingAuditRecord {
			return none, false
		}
		raw = rest
		if !bytes.Contains(line, id) {
			continue
		}
		event := jsonObject(line)
		req, _ := event["request"].(map[string]any)
		if req["id"] != q.Read.RequestID {
			continue
		}
		at := auditTime(event["time"])
		if offset < minimumOffset || !closed.IsZero() || at.IsZero() || at.Before(q.Read.BeganAt.Add(-skew)) ||
			at.After(q.Read.ReceivedAt.Add(skew)) || !emptyString(event["error"]) || event["errors"] != nil ||
			!matchesOpenBaoCurrentAuditRead(event, req, q) {
			return none, false
		}
		kind, _ := event["type"].(string)
		tokenID, _ := req["client_token_accessor"].(string)
		data, _ := req["data"].(map[string]any)
		versionSelector, _ := data["version"].(string)
		switch kind {
		case "request":
			if !opened.IsZero() || event["response"] != nil || !fields(data, "version") || !auditHMAC(versionSelector) {
				return none, false
			}
			opened, accessor, selector = at, tokenID, versionSelector
		case "response":
			if opened.IsZero() || at.Before(opened) || tokenID != accessor || req["mount_type"] != "kv" || req["mount_accessor"] != q.Source.MountAccessor ||
				(req["data"] != nil && (!fields(data, "version") || versionSelector != selector)) {
				return none, false
			}
			var ok bool
			result, ok = openBaoCurrentAuditFacts(event["response"])
			if !ok {
				return none, false
			}
			closed = at
		default:
			return none, false
		}
	}
	return result, !closed.IsZero()
}

func matchesOpenBaoCurrentAuditRead(event, request map[string]any, q OpenBaoCurrentAuditQuery) bool {
	auth, _ := event["auth"].(map[string]any)
	metadata, _ := auth["metadata"].(map[string]any)
	namespace, _ := request["namespace"].(map[string]any)
	accessor, _ := request["client_token_accessor"].(string)
	policies, _ := auth["policies"].([]any)
	return len(policies) == 1 && policies[0] == q.ReaderRole &&
		request["operation"] == "read" && request["path"] == q.Target.Binding.Reference.Path &&
		(request["mount_type"] == nil || request["mount_type"] == "" || request["mount_type"] == "kv") &&
		(request["mount_accessor"] == nil || request["mount_accessor"] == "" || request["mount_accessor"] == q.Source.MountAccessor) &&
		namespace["id"] == q.Source.NamespaceID && openBaoAuditNamespacePath(namespace["path"], q.Target.Vault.Namespace) &&
		auditHMAC(accessor) && auth["accessor"] == accessor &&
		metadata["role"] == q.ReaderRole && metadata["service_account_uid"] == q.Read.ReaderUID &&
		metadata["service_account_name"] == "iori-proxy" && metadata["service_account_namespace"] == "prt-iori"
}

func openBaoCurrentAuditFacts(raw any) (OpenBaoCurrentAuditResult, bool) {
	response, _ := raw.(map[string]any)
	data, _ := response["data"].(map[string]any)
	values, _ := data["data"].(map[string]any)
	meta, _ := data["metadata"].(map[string]any)
	ca, _ := values["ca"].(string)
	dsn, _ := values["dsn"].(string)
	deletion, _ := meta["deletion_time"].(string)
	if response["auth"] != nil || response["wrap_info"] != nil || !emptyString(response["error"]) || response["errors"] != nil ||
		!fields(data, "data", "metadata") || !fields(values, "ca", "dsn") || !auditHMAC(ca) || !auditHMAC(dsn) ||
		!fields(meta, "created_time", "deletion_time", "destroyed", "custom_metadata", "version") ||
		!emptyOpenBaoCustomMetadata(meta["custom_metadata"]) || meta["version"] != json.Number("1") || meta["destroyed"] != false ||
		(!emptyString(meta["deletion_time"]) && !auditHMAC(deletion)) {
		return OpenBaoCurrentAuditResult{}, false
	}
	result := OpenBaoCurrentAuditResult{CAHash: ca, DSNHash: dsn}
	created, _ := meta["created_time"].(string)
	if auditHMAC(created) {
		result.CreatedTimeHash = created
		return result, true
	}
	result.CreatedAt = auditTime(created)
	return result, !result.CreatedAt.IsZero() && result.CreatedAt.Format(time.RFC3339Nano) == created
}

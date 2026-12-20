// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	workloadPlanKind   = "workload_plan"
	profileFenceItemID = "profile-fence"
	profilePlanItemID  = "profile-plan"
)

// WorkloadPlanConfig pins the exact target and peer of a profile owner already
// selected by the installation. Its certificate is scoped to rendering or
// admission; the Iori status reader uses separate credentials.
type WorkloadPlanConfig struct {
	InstallationID string
	Target         store.FenceTarget
	Owner          ownerhttp.Config

	// OrderedProfileRead opts into the ordered fence-and-plan request for
	// a workload profile owner that supports it.
	OrderedProfileRead bool
}

type WorkloadPlanClient struct {
	installation string
	target       store.FenceTarget
	owner        *ownerhttp.Client
}

type WorkloadPlanQuery struct {
	Scope            statusevidence.Scope
	ProtectedTargets []store.FenceTarget
	ComponentID      string
	ProfileID        string // Omit to read the owner's current profile for this scope.
}

// WorkloadPlan is the scoped owner's profile read-back for rendering. Its
// physical paths are private metadata and must stay off Iori and status APIs.
type WorkloadPlan struct {
	Scope                       statusevidence.Scope
	Target                      store.FenceTarget
	ComponentID, ProfileID      string
	ClusterID, NamespaceUID     string
	ServiceAccountUID           string
	VaultAuthMount, VaultRole   string
	VaultAudience               string
	ACLDigest, LaunchPlanDigest string
	ProfileDigest, SnapshotID   string
	MeasuredAt, ReadAt          time.Time
	Bindings                    []statusevidence.Binding
	Render                      []WorkloadRenderBinding
	DirectDelivery              *DirectDeliveryPlan
	JobMigrationApproval        json.RawMessage
}

// DirectDeliveryPlan pins the material and token audiences used by the direct launcher.
// A federation audience selects the protected plan with two bound Pod tokens.
type DirectDeliveryPlan struct {
	ConfigMap               string                                 `json:"configMap"`
	MaterialDigest          string                                 `json:"materialDigest"`
	SubjectTokenAudience    string                                 `json:"subjectTokenAudience"`
	FederationTokenAudience string                                 `json:"federationTokenAudience,omitempty"`
	JobMigration            workloaddelivery.JobMigrationSelection `json:"jobMigration,omitzero"`
}

type WorkloadRenderBinding struct {
	Slot          string `json:"slot"`
	EnvName       string `json:"envName"`
	VaultDataPath string `json:"vaultDataPath"`
	// Encode the version as a string so the canonical launch digest preserves all int64 values.
	VaultKVVersion        decimal `json:"vaultKvVersion,omitempty"`
	Key                   string  `json:"key"`
	FileName              string  `json:"fileName"`
	DatabaseBindingDigest string  `json:"databaseBindingDigest,omitempty"`
}

func (binding *WorkloadRenderBinding) UnmarshalJSON(raw []byte) error {
	type fields WorkloadRenderBinding
	var parsed WorkloadRenderBinding
	wire := struct {
		*fields
		Digest json.RawMessage `json:"databaseBindingDigest"`
	}{fields: (*fields)(&parsed)}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return errMalformedEvidence
	}
	if wire.Digest != nil && (json.Unmarshal(wire.Digest, &parsed.DatabaseBindingDigest) != nil ||
		!workloaddelivery.ValidMaterialDigest(parsed.DatabaseBindingDigest)) {
		return errMalformedEvidence
	}
	*binding = parsed
	return nil
}

// NewWorkloadRenderBinding preserves the full physical KV version on the wire.
func NewWorkloadRenderBinding(slot, path string, version int64, key, file string) WorkloadRenderBinding {
	return WorkloadRenderBinding{Slot: slot, EnvName: slot, VaultDataPath: path, VaultKVVersion: decimal(version), Key: key, FileName: file}
}

type workloadPlanSelector struct {
	ComponentID string `json:"componentId"`
	ProfileID   string `json:"profileId,omitempty"`
}

type workloadPlanData struct {
	ProfileID            string                  `json:"profileId"`
	ClusterID            string                  `json:"clusterId"`
	NamespaceUID         string                  `json:"namespaceUid"`
	ServiceAccountUID    string                  `json:"serviceAccountUid"`
	VaultAuthMount       string                  `json:"vaultAuthMount"`
	VaultRole            string                  `json:"vaultRole"`
	VaultAudience        string                  `json:"vaultAudience"`
	ACLDigest            string                  `json:"aclDigest"`
	LaunchPlanDigest     string                  `json:"launchPlanDigest"`
	ProfileDigest        string                  `json:"profileDigest"`
	Bindings             []bindingData           `json:"bindings"`
	Render               []WorkloadRenderBinding `json:"render"`
	DirectDelivery       *DirectDeliveryPlan     `json:"directDelivery,omitempty"`
	JobMigrationApproval json.RawMessage         `json:"jobMigrationApproval,omitempty"`
}

func NewWorkloadPlanClient(config WorkloadPlanConfig) (*WorkloadPlanClient, error) {
	if config.Owner.Timeout == 0 {
		config.Owner.Timeout = 2 * time.Second
	}
	if !wireIDPattern.MatchString(config.InstallationID) || config.Target.Kind != "workloads" ||
		!referencePattern.MatchString(config.Target.TargetID) || config.Owner.Timeout > 3*time.Second {
		return nil, errOwnerConfig
	}
	config.Owner.Path = "/v1/readback"
	config.Owner.RequestLimit, config.Owner.ResponseLimit = maxOwnerBodyBytes, maxOwnerBodyBytes
	owner, err := ownerhttp.New(config.Owner)
	if err != nil {
		return nil, err
	}
	return &WorkloadPlanClient{installation: config.InstallationID, target: config.Target, owner: owner}, nil
}

// ReadWorkloadPlan returns nil on an authoritative missing or mismatch result.
// The caller supplies a trusted protected inventory and selects the configured
// client through current placement. Reading a plan gives no effect authority.
func (c *WorkloadPlanClient) ReadWorkloadPlan(ctx context.Context, query WorkloadPlanQuery) (*WorkloadPlan, error) {
	if c == nil || c.owner == nil {
		return nil, errOwnerConfig
	}
	scope, err := newWireScope(c.installation, query.Scope)
	if err != nil || !componentIDPattern.MatchString(query.ComponentID) ||
		(query.ProfileID != "" && !wireIDPattern.MatchString(query.ProfileID)) {
		return nil, errMalformedEvidence
	}
	targets, digest, ok := store.CanonicalFenceTargets(query.ProtectedTargets)
	if !ok || digest != scope.ProtectedTargetsDigest || !slices.Contains(targets, c.target) {
		return nil, errUnresolvedTarget
	}
	return c.readPlan(ctx, scope, query)
}

func (c *WorkloadPlanClient) readPlan(ctx context.Context, scope wireScope, query WorkloadPlanQuery) (*WorkloadPlan, error) {
	result, err := c.readItem(ctx, scope, workloadPlanKind, workloadPlanSelector{ComponentID: query.ComponentID, ProfileID: query.ProfileID})
	if err != nil {
		return nil, err
	}
	return decodeWorkloadPlanResult(result, query, c.target)
}

func (c *WorkloadPlanClient) readPlanWithFence(ctx context.Context, scope wireScope, query WorkloadPlanQuery) (*WorkloadPlan, WorkloadFenceObservation, error) {
	started := time.Now()
	results, err := c.readItems(ctx, scope,
		wireItem{ItemID: profileFenceItemID, Target: c.target, Kind: "fence", Selector: struct{}{}},
		wireItem{ItemID: profilePlanItemID, Target: c.target, Kind: workloadPlanKind,
			Selector: workloadPlanSelector{ComponentID: query.ComponentID, ProfileID: query.ProfileID}},
	)
	if err != nil {
		return nil, WorkloadFenceObservation{}, err
	}
	before, err := decodeOpenWorkloadFence(ctx, results[0], scope, started)
	if err != nil {
		return nil, WorkloadFenceObservation{}, err
	}
	plan, err := decodeWorkloadPlanResult(results[1], query, c.target)
	if err != nil {
		return nil, WorkloadFenceObservation{}, err
	}
	if ctx.Err() != nil {
		return nil, WorkloadFenceObservation{}, errOwnerUnavailable
	}
	return plan, before, nil
}

func decodeWorkloadPlanResult(result wireResult, query WorkloadPlanQuery, target store.FenceTarget) (*WorkloadPlan, error) {
	switch result.Result {
	case statusevidence.Confirmed:
		return decodeWorkloadPlan(result.Value, query, target)
	case statusevidence.MissingOrMismatch:
		if result.Value == nil {
			return nil, nil
		}
	case statusevidence.Unavailable:
		if result.Value == nil {
			return nil, errOwnerUnavailable
		}
	}
	return nil, errMalformedEvidence
}

func (c *WorkloadPlanClient) readItem(ctx context.Context, scope wireScope, kind string, selector any) (wireResult, error) {
	results, err := c.readItems(ctx, scope, wireItem{ItemID: "plan", Target: c.target, Kind: kind, Selector: selector})
	if err != nil {
		return wireResult{}, err
	}
	return results[0], nil
}

func (c *WorkloadPlanClient) readItems(ctx context.Context, scope wireScope, items ...wireItem) ([]wireResult, error) {
	if ctx.Err() != nil {
		return nil, errOwnerUnavailable
	}
	requestID, err := uuid.NewRandom()
	if err != nil {
		return nil, errOwnerUnavailable
	}
	packet := wireRequest{Version: 1, RequestID: requestID.String(), Scope: scope, Items: items}
	payload, err := json.Marshal(packet)
	if err != nil {
		return nil, errMalformedEvidence
	}
	raw, err := c.owner.Post(ctx, payload)
	if err != nil || ctx.Err() != nil {
		return nil, errOwnerUnavailable
	}
	reply, err := decodeResponse(raw, packet)
	if err != nil {
		return nil, err
	}
	for i, item := range items {
		result := reply.Results[i]
		if result.ItemID != item.ItemID || result.Target != item.Target || result.Kind != item.Kind {
			return nil, errMalformedEvidence
		}
	}
	if ctx.Err() != nil {
		return nil, errOwnerUnavailable
	}
	return reply.Results, nil
}

func decodeWorkloadPlan(value *wireValue, query WorkloadPlanQuery, target store.FenceTarget) (*WorkloadPlan, error) {
	if value == nil || !wireIDPattern.MatchString(value.SnapshotID) || value.MeasuredAt.IsZero() ||
		value.ReadAt.Before(value.MeasuredAt.Time) ||
		value.ValidFrom != nil || value.ValidThrough != nil {
		return nil, errMalformedEvidence
	}
	data, bindings, err := decodeWorkloadPlanData(value.Data, query.ProfileID, true)
	if err != nil || !pinnedWorkloadRender(data.Render) ||
		(data.DirectDelivery != nil && !data.DirectDelivery.JobMigration.IsZero()) {
		return nil, errMalformedEvidence
	}
	plan := data.workloadPlan(query.Scope, target, query.ComponentID, bindings)
	plan.SnapshotID, plan.MeasuredAt, plan.ReadAt = value.SnapshotID, value.MeasuredAt.Time, value.ReadAt.Time
	return plan, nil
}

func (data workloadPlanData) workloadPlan(scope statusevidence.Scope, target store.FenceTarget, component string, bindings []statusevidence.Binding) *WorkloadPlan {
	return &WorkloadPlan{
		Scope: scope, Target: target, ComponentID: component, ProfileID: data.ProfileID,
		ClusterID: data.ClusterID, NamespaceUID: data.NamespaceUID, ServiceAccountUID: data.ServiceAccountUID,
		VaultAuthMount: data.VaultAuthMount, VaultRole: data.VaultRole, VaultAudience: data.VaultAudience,
		ACLDigest: data.ACLDigest, LaunchPlanDigest: data.LaunchPlanDigest, ProfileDigest: data.ProfileDigest,
		Bindings: bindings, Render: data.Render, DirectDelivery: data.DirectDelivery, JobMigrationApproval: data.JobMigrationApproval,
	}
}

func decodeWorkloadPlanData(raw []byte, profileID string, requireBindingDigest bool) (workloadPlanData, []statusevidence.Binding, error) {
	var data workloadPlanData
	if decodeObject(raw, &data) != nil || !wireIDPattern.MatchString(data.ProfileID) ||
		(profileID != "" && profileID != data.ProfileID) || !referencePattern.MatchString(data.ClusterID) ||
		!referencePattern.MatchString(data.NamespaceUID) || !referencePattern.MatchString(data.ServiceAccountUID) ||
		!validProviderStrings(data.VaultAudience) || !validWorkloadPlanDelivery(data) || !validJobMigrationReceipt(data) ||
		!wireDigestPattern.MatchString(data.ACLDigest) || !wireDigestPattern.MatchString(data.LaunchPlanDigest) ||
		!wireDigestPattern.MatchString(data.ProfileDigest) || data.Bindings == nil || data.Render == nil || len(data.Bindings) != len(data.Render) {
		return workloadPlanData{}, nil, errMalformedEvidence
	}
	bindings, err := bindingEvidence(data.Bindings)
	if _, canonicalErr := jcs.Transform(raw); canonicalErr != nil || err != nil ||
		!matchingWorkloadRender(bindings, data.Render, data.DirectDelivery != nil, requireBindingDigest) {
		return workloadPlanData{}, nil, errMalformedEvidence
	}
	return data, bindings, nil
}

func validWorkloadPlanDelivery(data workloadPlanData) bool {
	direct := data.DirectDelivery
	if direct == nil {
		return literalVaultPath(data.VaultAuthMount, 255) && referencePattern.MatchString(data.VaultRole)
	}
	return data.VaultAuthMount == "" && data.VaultRole == "" && pinnedWorkloadRender(data.Render) &&
		(direct.JobMigration.IsZero() || direct.JobMigration.Valid() && direct.FederationTokenAudience != "") &&
		workloaddelivery.ValidConfigMapName(direct.ConfigMap) &&
		workloaddelivery.ValidMaterialDigest(direct.MaterialDigest) &&
		validDirectTokenAudiences(direct.SubjectTokenAudience, direct.FederationTokenAudience, data.VaultAudience)
}

func validDirectTokenAudiences(subject, federation, vault string) bool {
	if federation != "" {
		return workloaddelivery.ValidFederatedAudiences(subject, federation, vault)
	}
	return workloaddelivery.ValidSubjectTokenAudience(subject) && subject != vault &&
		!strings.ContainsFunc(vault, unicode.IsSpace)
}

func matchingWorkloadRender(bindings []statusevidence.Binding, render []WorkloadRenderBinding, direct, requireBindingDigest bool) bool {
	slots := make(map[string]string, len(bindings))
	for _, binding := range bindings {
		slots[binding.Slot] = binding.Kind
	}
	files := make(map[string]struct{}, len(render))
	for _, entry := range render {
		kind, slotExists := slots[entry.Slot]
		_, fileExists := files[entry.FileName]
		if !slotExists || entry.Slot != entry.EnvName || fileExists || !referencePattern.MatchString(entry.FileName) ||
			!referencePattern.MatchString(entry.Key) || (kind != "database" && !vaultinput.ValidKey(entry.Key)) ||
			entry.VaultKVVersion < 0 || (kind != "database" && entry.VaultKVVersion > 1) ||
			!literalVaultPath(entry.VaultDataPath, 2048) || !strings.Contains(entry.VaultDataPath, "/data/") {
			return false
		}
		digest := entry.DatabaseBindingDigest
		if kind == "database" {
			if (requireBindingDigest || digest != "") && !workloaddelivery.ValidMaterialDigest(digest) {
				return false
			}
		} else if digest != "" {
			return false
		}
		if direct {
			reference := workloaddelivery.Reference{Path: entry.VaultDataPath, Version: strconv.FormatInt(int64(entry.VaultKVVersion), 10)}
			if !reference.Valid() || !vaultinput.ValidKey(entry.Key) {
				return false
			}
		}
		delete(slots, entry.Slot)
		files[entry.FileName] = struct{}{}
	}
	return len(slots) == 0
}

func pinnedWorkloadRender(render []WorkloadRenderBinding) bool {
	return !slices.ContainsFunc(render, func(entry WorkloadRenderBinding) bool { return entry.VaultKVVersion == 0 })
}

func literalVaultPath(value string, limit int) bool {
	if len(value) > limit {
		return false
	}
	for part := range strings.SplitSeq(value, "/") {
		if !referencePattern.MatchString(part) {
			return false
		}
	}
	return true
}

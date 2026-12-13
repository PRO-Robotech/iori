// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

const approvedPlanPublishPath = "/v1/workload-plans"

// WorkloadFenceReader observes the protected effect journal and confirms only
// an open exact fence for its installed target.
type WorkloadFenceReader interface {
	ReadWorkloadFence(context.Context, WorkloadFenceQuery) (WorkloadFenceObservation, error)
}

type WorkloadPlanPeer struct {
	PeerURI string               `json:"peerUri"`
	Scopes  []WorkloadOwnerScope `json:"scopes"`
}

// WorkloadPlanProfileProposalReader enrolls one corroborator for one explicit
// protected direct-delivery profile. Its URI and key are reserved for this role.
type WorkloadPlanProfileProposalReader struct {
	PeerURI       string
	PeerKeySHA256 [sha256.Size]byte
	AccountID     string
	ProjectID     string
	ApplicationID string
	EnvironmentID string
	TargetID      string
	ComponentID   string
	ProfileID     string
}

type WorkloadPlanOwnerConfig struct {
	InstallationID         string
	Timeout                time.Duration
	Readers                []WorkloadPlanPeer
	Provisioners           []WorkloadPlanPeer
	ProfileProposalReaders []WorkloadPlanProfileProposalReader
	Fences                 map[string]WorkloadFenceReader // Keyed by workload target ID.
	// DirectMaterials independently checks the Kubernetes identity and delivery
	// material. Its keys identify the targets that require direct delivery.
	DirectMaterials map[string]WorkloadProfileVerifier
}

type approvedWorkloadPlanOwner struct {
	store           ApprovedWorkloadPlanStore
	fences          map[string]WorkloadFenceReader
	directMaterials map[string]WorkloadProfileVerifier
}

// NewWorkloadPlanOwner returns separate read and provisioner handlers. Both
// listeners must require and verify client certificates.
func NewWorkloadPlanOwner(config WorkloadPlanOwnerConfig, storage ApprovedWorkloadPlanStore) (http.Handler, http.Handler, error) {
	if storage == nil || len(config.Fences) == 0 || len(config.Readers) == 0 || len(config.Provisioners) == 0 {
		return nil, nil, errOwnerConfig
	}
	if config.Timeout == 0 {
		config.Timeout = 2 * time.Second
	}
	fences := make(map[string]WorkloadFenceReader, len(config.Fences))
	for target, reader := range config.Fences {
		if !referencePattern.MatchString(target) || reader == nil {
			return nil, nil, errOwnerConfig
		}
		fences[target] = reader
	}
	directMaterials := make(map[string]WorkloadProfileVerifier, len(config.DirectMaterials))
	for target, verifier := range config.DirectMaterials {
		if fences[target] == nil || verifier == nil {
			return nil, nil, errOwnerConfig
		}
		directMaterials[target] = verifier
	}
	readers := make(map[string]*workloadAccess, len(config.Readers))
	provisioners := make(map[string]*workloadAccess, len(config.Provisioners))
	for _, group := range []struct {
		peers  []WorkloadPlanPeer
		access map[string]*workloadAccess
	}{{config.Readers, readers}, {config.Provisioners, provisioners}} {
		for _, peer := range group.peers {
			if readers[peer.PeerURI] != nil || provisioners[peer.PeerURI] != nil {
				return nil, nil, errOwnerConfig
			}
			access, err := compileWorkloadAccess(WorkloadOwnerConfig{
				InstallationID: config.InstallationID, CallerURI: peer.PeerURI, Scopes: peer.Scopes, Timeout: config.Timeout,
			})
			if err != nil {
				return nil, nil, err
			}
			for _, scope := range peer.Scopes {
				for _, target := range scope.TargetIDs {
					if fences[target] == nil {
						return nil, nil, errOwnerConfig
					}
				}
			}
			group.access[peer.PeerURI] = access
		}
	}
	proposalReaders := make(map[string]WorkloadPlanProfileProposalReader, len(config.ProfileProposalReaders))
	proposalKeys := make(map[[sha256.Size]byte]struct{}, len(config.ProfileProposalReaders))
	for _, peer := range config.ProfileProposalReaders {
		_, duplicateURI := proposalReaders[peer.PeerURI]
		_, duplicateKey := proposalKeys[peer.PeerKeySHA256]
		if duplicateURI || duplicateKey || readers[peer.PeerURI] != nil || provisioners[peer.PeerURI] != nil ||
			!validOwnerPeerURI(peer.PeerURI) || peer.PeerKeySHA256 == ([sha256.Size]byte{}) ||
			!referencePattern.MatchString(peer.AccountID) || !referencePattern.MatchString(peer.ProjectID) ||
			!applicationIDPattern.MatchString(peer.ApplicationID) || !environmentIDPattern.MatchString(peer.EnvironmentID) ||
			directMaterials[peer.TargetID] == nil || !componentIDPattern.MatchString(peer.ComponentID) ||
			!wireIDPattern.MatchString(peer.ProfileID) {
			return nil, nil, errOwnerConfig
		}
		proposalReaders[peer.PeerURI], proposalKeys[peer.PeerKeySHA256] = peer, struct{}{}
	}
	owner := &approvedWorkloadPlanOwner{store: storage, fences: fences, directMaterials: directMaterials}
	ordinary := func(path string, peers map[string]*workloadAccess,
		handle func(context.Context, http.ResponseWriter, *workloadAccess, []byte)) http.Handler {
		return workloadAuthorityRequestHandler(path, config.Timeout, func(r *http.Request) (*workloadAccess, bool) {
			access, ok := authenticateWorkloadAuthorityPeer(r, peers)
			if ok && len(proposalKeys) != 0 {
				_, proposalKey := proposalKeys[sha256.Sum256(r.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)]
				ok = !proposalKey
			}
			return access, ok
		}, handle)
	}
	read := ordinary(workloadReadbackPath, readers, owner.read)
	publish := ordinary(approvedPlanPublishPath, provisioners, owner.publish)
	if len(proposalReaders) == 0 {
		return read, publish, nil
	}
	proposal := workloadAuthorityRequestHandler(workloadProfileProposalPath, config.Timeout, func(r *http.Request) (profileProposalPeer, bool) {
		if len(r.Header.Values("Authorization")) != 0 || r.TLS == nil || !ownerhttp.PeerValidAt(*r.TLS, time.Now()) {
			return profileProposalPeer{}, false
		}
		leaf := r.TLS.PeerCertificates[0]
		if len(leaf.URIs) != 1 || leaf.URIs[0] == nil || len(leaf.RawSubjectPublicKeyInfo) == 0 {
			return profileProposalPeer{}, false
		}
		peer, enrolled := proposalReaders[leaf.URIs[0].String()]
		return profileProposalPeer{grant: peer, connection: r.TLS}, enrolled && matchesOwnerPeer(leaf, peer.PeerURI) &&
			sha256.Sum256(leaf.RawSubjectPublicKeyInfo) == peer.PeerKeySHA256
	}, func(ctx context.Context, w http.ResponseWriter, peer profileProposalPeer, body []byte) {
		owner.readProposal(ctx, w, config.InstallationID, peer, body)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == workloadProfileProposalPath {
			deadline := time.Now().Add(config.Timeout)
			if r.TLS != nil && len(r.TLS.PeerCertificates) != 0 && r.TLS.PeerCertificates[0] != nil {
				if expires := r.TLS.PeerCertificates[0].NotAfter; expires.Before(deadline) {
					deadline = expires
				}
			}
			ctx, cancel := context.WithDeadline(r.Context(), deadline)
			defer cancel()
			deadline, _ = ctx.Deadline()
			controller := http.NewResponseController(w)
			if controller.SetReadDeadline(deadline) == nil {
				defer func() { _ = controller.SetReadDeadline(time.Time{}) }()
			}
			proposal.ServeHTTP(w, r.WithContext(ctx))
			return
		}
		read.ServeHTTP(w, r)
	}), publish, nil
}

type profileProposalPeer struct {
	grant      WorkloadPlanProfileProposalReader
	connection *tls.ConnectionState
}

func (p profileProposalPeer) valid() bool {
	return ownerhttp.PeerValidAt(*p.connection, time.Now())
}

func workloadAuthorityHandler(path string, budget time.Duration, peers map[string]*workloadAccess,
	handle func(context.Context, http.ResponseWriter, *workloadAccess, []byte)) http.Handler {
	return workloadAuthorityRequestHandler(path, budget, func(r *http.Request) (*workloadAccess, bool) {
		return authenticateWorkloadAuthorityPeer(r, peers)
	}, handle)
}

func authenticateWorkloadAuthorityPeer(r *http.Request, peers map[string]*workloadAccess) (*workloadAccess, bool) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || r.TLS.PeerCertificates[0] == nil {
		return nil, false
	}
	leaf := r.TLS.PeerCertificates[0]
	if len(leaf.URIs) != 1 || leaf.URIs[0] == nil {
		return nil, false
	}
	access := peers[leaf.URIs[0].String()]
	return access, access != nil && access.authenticated(r)
}

func workloadAuthorityRequestHandler[Peer any](path string, budget time.Duration, authenticate func(*http.Request) (Peer, bool),
	handle func(context.Context, http.ResponseWriter, Peer, []byte)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.EscapedPath() != path || r.URL.ForceQuery || r.URL.RawQuery != "" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		peer, ok := authenticate(r)
		if !ok {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if !workloadJSONRequest(r) {
			http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxOwnerBodyBytes))
		if err != nil {
			var limit *http.MaxBytesError
			if errors.As(err, &limit) {
				http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
			} else {
				http.Error(w, "invalid workload authority request", http.StatusBadRequest)
			}
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), budget)
		defer cancel()
		handle(ctx, w, peer, body)
	})
}

type workloadPlanPublication struct {
	Version     int               `json:"version"`
	Scope       wireScope         `json:"scope"`
	Target      store.FenceTarget `json:"target"`
	ComponentID string            `json:"componentId"`
	ProfileID   string            `json:"profileId"`
	Data        json.RawMessage   `json:"data"`
}

func (o *approvedWorkloadPlanOwner) publish(ctx context.Context, w http.ResponseWriter, access *workloadAccess, body []byte) {
	var packet workloadPlanPublication
	if decodeObject(body, &packet) != nil || packet.Version != 1 {
		http.Error(w, "invalid plan publication", http.StatusBadRequest)
		return
	}
	if !access.allows(packet.Scope, packet.Target.TargetID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	selection := planOwnerSelection(packet.Scope, packet.Target, packet.ComponentID, packet.ProfileID)
	record := ApprovedWorkloadPlan{Selection: selection, Data: packet.Data}
	data, err := CanonicalApprovedWorkloadPlan(record)
	if err != nil {
		http.Error(w, "invalid plan publication", http.StatusBadRequest)
		return
	}
	planData, bindings, err := decodeWorkloadPlanData(data, selection.ProfileID)
	if err != nil {
		planOwnerUnavailable(w)
		return
	}
	fenceQuery := selection.fenceQuery()
	before, err := o.fence(ctx, fenceQuery)
	if err != nil {
		planOwnerUnavailable(w)
		return
	}
	plan := planData.workloadPlan(selection.Scope, selection.Target, selection.ComponentID, bindings)
	matches, err := verifyWorkloadPlanMaterial(ctx, plan, o.directMaterials[selection.Target.TargetID])
	if err != nil {
		planOwnerUnavailable(w)
		return
	}
	if plan.DirectDelivery != nil {
		checked, err := o.fence(ctx, fenceQuery)
		if err != nil || before.InventoryDigest != checked.InventoryDigest {
			planOwnerUnavailable(w)
			return
		}
	}
	if !matches {
		http.Error(w, "workload delivery material does not match the plan", http.StatusUnprocessableEntity)
		return
	}
	record.Data = data
	saved, outcome := o.store.PutApprovedWorkloadPlan(ctx, record)
	if outcome != nil && !errors.Is(outcome, ErrWorkloadPlanConflict) {
		planOwnerUnavailable(w)
		return
	}
	after, err := o.fence(ctx, fenceQuery)
	if err != nil || before.InventoryDigest != after.InventoryDigest || ctx.Err() != nil {
		planOwnerUnavailable(w)
		return
	}
	if outcome != nil {
		http.Error(w, "plan conflicts with an approved record", http.StatusConflict)
		return
	}
	if saved.Selection != selection || !bytes.Equal(saved.Data, data) || !validSnapshotTime(saved.ApprovedAt) ||
		!validSnapshotTime(saved.ReadAt) || saved.ReadAt.Before(saved.ApprovedAt) {
		planOwnerUnavailable(w)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (o *approvedWorkloadPlanOwner) read(ctx context.Context, w http.ResponseWriter, access *workloadAccess, body []byte) {
	var packet workloadReadRequest
	if decodeObject(body, &packet) != nil || packet.Version != 1 || !wireIDPattern.MatchString(packet.RequestID) ||
		len(packet.Items) == 0 || len(packet.Items) > maxBatchItems {
		http.Error(w, "invalid plan read", http.StatusBadRequest)
		return
	}
	selections := make([]WorkloadProfileQuery, 0, len(packet.Items))
	ids := make(map[string]struct{}, len(packet.Items))
	for _, item := range packet.Items {
		selection, err := parsePlanOwnerReadItem(packet.Scope, item)
		if _, duplicate := ids[item.ItemID]; err != nil || duplicate {
			http.Error(w, "invalid plan read", http.StatusBadRequest)
			return
		}
		if !access.allows(packet.Scope, item.Target.TargetID) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		ids[item.ItemID] = struct{}{}
		selections = append(selections, selection)
	}
	// A fence followed by a plan for the same target begins at one fresh
	// observation. The plan still checks the fence again after its material.
	var leadingFence *WorkloadFenceObservation
	if len(packet.Items) == 2 && packet.Items[0].ItemID == profileFenceItemID && packet.Items[0].Kind == "fence" &&
		packet.Items[1].ItemID == profilePlanItemID && packet.Items[1].Kind == workloadPlanKind && packet.Items[0].Target == packet.Items[1].Target {
		before, err := o.fence(ctx, selections[0].fenceQuery())
		if err != nil {
			planOwnerUnavailable(w)
			return
		}
		leadingFence = &before
	}
	response := wireResponse{Version: packet.Version, RequestID: packet.RequestID, Scope: packet.Scope,
		Results: make([]wireResult, 0, len(selections))}
	initial, err := json.Marshal(response)
	if err != nil {
		planOwnerUnavailable(w)
		return
	}
	size := len(initial)
	for i, selection := range selections {
		row := o.readItem(ctx, packet.Items[i], selection, leadingFence)
		if ctx.Err() != nil || (leadingFence != nil && i == 0 && row.Result != statusevidence.Confirmed) {
			planOwnerUnavailable(w)
			return
		}
		encoded, err := json.Marshal(row)
		if err != nil {
			planOwnerUnavailable(w)
			return
		}
		size += len(encoded) + 1
		if size > maxOwnerBodyBytes {
			http.Error(w, "readback response too large", http.StatusRequestEntityTooLarge)
			return
		}
		response.Results = append(response.Results, row)
	}
	writePlanReadback(ctx, w, response, nil)
}

func (o *approvedWorkloadPlanOwner) readProposal(ctx context.Context, w http.ResponseWriter, installation string,
	peer profileProposalPeer, body []byte) {
	var packet workloadReadRequest
	if decodeObject(body, &packet) != nil || packet.Version != 1 || !wireIDPattern.MatchString(packet.RequestID) ||
		(len(packet.Items) != 1 && len(packet.Items) != 2) || packet.Items[0].Kind != "fence" {
		http.Error(w, "invalid profile proposal read", http.StatusBadRequest)
		return
	}
	opening := packet.Items[0]
	fence, err := parsePlanOwnerReadItem(packet.Scope, opening)
	if err != nil {
		http.Error(w, "invalid profile proposal read", http.StatusBadRequest)
		return
	}
	selection := fence
	if len(packet.Items) == 1 {
		if opening.ItemID != "plan" {
			http.Error(w, "invalid profile proposal read", http.StatusBadRequest)
			return
		}
	} else {
		proposal := packet.Items[1]
		if opening.ItemID != profileFenceItemID || proposal.ItemID != profilePlanItemID || proposal.Kind != workloadProfileProposalKind ||
			proposal.Target != opening.Target {
			http.Error(w, "invalid profile proposal read", http.StatusBadRequest)
			return
		}
		proposal.Kind = workloadPlanKind
		selection, err = parsePlanOwnerReadItem(packet.Scope, proposal)
		if err != nil || selection.ProfileID == "" {
			http.Error(w, "invalid profile proposal read", http.StatusBadRequest)
			return
		}
	}
	grant := peer.grant
	address := wireAddress{AccountID: grant.AccountID, ProjectID: grant.ProjectID, ApplicationID: grant.ApplicationID, EnvironmentID: grant.EnvironmentID}
	if packet.Scope.InstallationID != installation || packet.Scope.Address != address || opening.Target.TargetID != grant.TargetID ||
		(len(packet.Items) == 2 && (selection.ComponentID != grant.ComponentID || selection.ProfileID != grant.ProfileID)) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if ctx.Err() != nil || !peer.valid() {
		planOwnerUnavailable(w)
		return
	}
	started := time.Now()
	observed := o.readItem(ctx, opening, fence, nil)
	if _, err := decodeOpenWorkloadFence(ctx, observed, packet.Scope, started); err != nil {
		planOwnerUnavailable(w)
		return
	}
	response := wireResponse{Version: packet.Version, RequestID: packet.RequestID, Scope: packet.Scope, Results: []wireResult{observed}}
	if len(packet.Items) == 2 {
		response.Results = append(response.Results, o.readApprovedProfileProposal(ctx, packet.Items[1], selection))
	}
	writePlanReadback(ctx, w, response, peer.valid)
}

// readApprovedProfileProposal returns immutable evidence to the enrolled
// corroborator, which verifies live material and reads its own closing fence.
func (o *approvedWorkloadPlanOwner) readApprovedProfileProposal(ctx context.Context, item workloadReadItem, selection WorkloadProfileQuery) wireResult {
	row := wireResult{ItemID: item.ItemID, Target: item.Target, Kind: item.Kind, Result: statusevidence.Unavailable}
	if ctx.Err() != nil {
		return row
	}
	saved, err := o.store.FindApprovedWorkloadPlan(ctx, selection)
	if err != nil || ctx.Err() != nil {
		return row
	}
	if saved == nil {
		row.Result = statusevidence.MissingOrMismatch
		return row
	}
	value := approvedPlanValue(*saved, selection)
	if value == nil {
		return row
	}
	plan, _, err := decodeWorkloadPlanData(value.Data, selection.ProfileID)
	if err == nil && plan.DirectDelivery != nil && plan.DirectDelivery.FederationTokenAudience != "" {
		row.Result, row.Value = statusevidence.Confirmed, value
	}
	return row
}

func writePlanReadback(ctx context.Context, w http.ResponseWriter, response wireResponse, authorized func() bool) {
	encoded, err := json.Marshal(response)
	if err != nil || ctx.Err() != nil || (authorized != nil && !authorized()) {
		planOwnerUnavailable(w)
		return
	}
	if len(encoded) > maxOwnerBodyBytes {
		http.Error(w, "readback response too large", http.StatusRequestEntityTooLarge)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(encoded)
}

func parsePlanOwnerReadItem(scope wireScope, item workloadReadItem) (WorkloadProfileQuery, error) {
	if !wireIDPattern.MatchString(item.ItemID) {
		return WorkloadProfileQuery{}, errMalformedEvidence
	}
	switch item.Kind {
	case "fence":
		if decodeObject(item.Selector, &struct{}{}) != nil {
			return WorkloadProfileQuery{}, errMalformedEvidence
		}
		query := planOwnerSelection(scope, item.Target, "", "")
		return query, validateWorkloadPlanScope(query)
	case workloadPlanKind:
		var selector struct {
			ComponentID string  `json:"componentId"`
			ProfileID   *string `json:"profileId"`
		}
		if decodeObject(item.Selector, &selector) != nil || (selector.ProfileID != nil && !wireIDPattern.MatchString(*selector.ProfileID)) {
			return WorkloadProfileQuery{}, errMalformedEvidence
		}
		var profile string
		if selector.ProfileID != nil {
			profile = *selector.ProfileID
		}
		query := planOwnerSelection(scope, item.Target, selector.ComponentID, profile)
		return query, ValidateWorkloadPlanSelection(query)
	default:
		return WorkloadProfileQuery{}, errMalformedEvidence
	}
}

func planOwnerSelection(scope wireScope, target store.FenceTarget, component, profile string) WorkloadProfileQuery {
	address := scope.Address
	return WorkloadProfileQuery{InstallationID: scope.InstallationID, Target: target, ComponentID: component, ProfileID: profile,
		Scope: statusevidence.Scope{Address: store.Address{AccountID: address.AccountID, ProjectID: address.ProjectID,
			ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID}, AssignmentGeneration: int64(scope.AssignmentGeneration),
			SpecRevision: int64(scope.SpecRevision), ProtectedTargetsDigest: scope.ProtectedTargetsDigest}}
}

func (selection WorkloadProfileQuery) fenceQuery() WorkloadFenceQuery {
	return WorkloadFenceQuery{InstallationID: selection.InstallationID, Scope: selection.Scope, Target: selection.Target}
}

func (o *approvedWorkloadPlanOwner) fence(ctx context.Context, query WorkloadFenceQuery) (WorkloadFenceObservation, error) {
	reader := o.fences[query.Target.TargetID]
	if reader == nil {
		return WorkloadFenceObservation{}, errUnresolvedTarget
	}
	state, err := reader.ReadWorkloadFence(ctx, query)
	if err != nil || !wireDigestPattern.MatchString(state.InventoryDigest) || ctx.Err() != nil {
		return WorkloadFenceObservation{}, errOwnerUnavailable
	}
	return state, nil
}

func verifyWorkloadPlanMaterial(ctx context.Context, plan *WorkloadPlan, verifier WorkloadProfileVerifier) (bool, error) {
	if plan.DirectDelivery == nil {
		return verifier == nil, nil
	}
	if verifier == nil {
		return false, errOwnerUnavailable
	}
	return verifier(ctx, plan)
}

// WorkloadPlanMaterialObservation identifies the native approval checked inside
// the fence bracket. An empty SnapshotID means the owner found no approval.
// The closing reader receives metadata even when the material did not match.
type WorkloadPlanMaterialObservation struct {
	Selection  WorkloadProfileQuery
	SnapshotID string
	ReadAt     time.Time
	Matches    bool
}

// FencedApprovedWorkloadPlan contains a canonical approval and material verified
// between two matching, independently authorized open fence observations.
type FencedApprovedWorkloadPlan struct {
	selection WorkloadProfileQuery
	value     *wireValue
}

// Plan decodes the checked canonical approval for a private plan reader.
func (p FencedApprovedWorkloadPlan) Plan() (*WorkloadPlan, error) {
	return decodeWorkloadPlan(p.value, WorkloadPlanQuery{
		Scope: p.selection.Scope, ComponentID: p.selection.ComponentID, ProfileID: p.selection.ProfileID,
	}, p.selection.Target)
}

// Snapshot returns a private copy of the canonical Plan readback. SnapshotID
// covers the approved bytes, selection and approval time. Its receipt also
// binds the time at which the row was read.
func (p FencedApprovedWorkloadPlan) Snapshot() ApprovedWorkloadPlan {
	if p.value == nil {
		return ApprovedWorkloadPlan{}
	}
	return ApprovedWorkloadPlan{
		Selection: p.selection, Data: bytes.Clone(p.value.Data), ApprovedAt: p.value.MeasuredAt.Time,
		ReadAt: p.value.ReadAt.Time,
	}
}

// DecodeApprovedWorkloadPlanSnapshot verifies the exact approved bytes and
// selection, and derives the same snapshot identity as the native owner.
func DecodeApprovedWorkloadPlanSnapshot(selection WorkloadProfileQuery, snapshot ApprovedWorkloadPlan) (*WorkloadPlan, error) {
	readback := FencedApprovedWorkloadPlan{selection: snapshot.Selection, value: approvedPlanValue(snapshot, selection)}
	return readback.Plan()
}

// ReadFencedApprovedWorkloadPlan reads the installed store and verifies live
// material between two reads of the same exact fence. Callers authenticate the
// reader and scope, and each fence callback authenticates its own open-fence
// observation for the supplied query. A nil plan and nil error mean confirmed
// absence or mismatch after the closing fence.
func ReadFencedApprovedWorkloadPlan(ctx context.Context, selection WorkloadProfileQuery,
	storage ApprovedWorkloadPlanStore, verify WorkloadProfileVerifier,
	before func(context.Context, WorkloadFenceQuery) (WorkloadFenceObservation, error),
	after func(context.Context, WorkloadFenceQuery, WorkloadPlanMaterialObservation) (WorkloadFenceObservation, error),
) (*FencedApprovedWorkloadPlan, error) {
	if ctx == nil || storage == nil || before == nil || after == nil {
		return nil, errOwnerConfig
	}
	if err := ValidateWorkloadPlanSelection(selection); err != nil {
		return nil, err
	}
	query := selection.fenceQuery()
	opening, err := before(ctx, query)
	if err != nil || !wireDigestPattern.MatchString(opening.InventoryDigest) || ctx.Err() != nil {
		return nil, errOwnerUnavailable
	}
	saved, err := storage.FindApprovedWorkloadPlan(ctx, selection)
	if err != nil {
		return nil, errOwnerUnavailable
	}
	var readback FencedApprovedWorkloadPlan
	material := WorkloadPlanMaterialObservation{Selection: selection}
	if saved != nil {
		value := approvedPlanValue(*saved, selection)
		if value == nil {
			return nil, errOwnerUnavailable
		}
		readback = FencedApprovedWorkloadPlan{selection: saved.Selection, value: value}
		plan, err := readback.Plan()
		if err != nil {
			return nil, errOwnerUnavailable
		}
		matches, err := verifyWorkloadPlanMaterial(ctx, plan, verify)
		if err != nil {
			return nil, errOwnerUnavailable
		}
		material = WorkloadPlanMaterialObservation{
			Selection: saved.Selection, SnapshotID: value.SnapshotID, ReadAt: value.ReadAt.Time, Matches: matches,
		}
	}
	closing, err := after(ctx, query, material)
	if err != nil || opening.InventoryDigest != closing.InventoryDigest || ctx.Err() != nil {
		return nil, errOwnerUnavailable
	}
	if !material.Matches {
		return nil, nil
	}
	return &readback, nil
}

func (o *approvedWorkloadPlanOwner) readItem(ctx context.Context, item workloadReadItem, selection WorkloadProfileQuery, leadingFence *WorkloadFenceObservation) wireResult {
	result := wireResult{ItemID: item.ItemID, Target: item.Target, Kind: item.Kind, Result: statusevidence.Unavailable}
	before := o.fence
	if leadingFence != nil {
		before = func(context.Context, WorkloadFenceQuery) (WorkloadFenceObservation, error) {
			return *leadingFence, nil
		}
	}
	if item.Kind == "fence" {
		observed, err := before(ctx, selection.fenceQuery())
		if err != nil {
			return result
		}
		revision, unresolved := decimal(selection.Scope.SpecRevision), 0
		data, err := json.Marshal(profileFenceData{InstalledFence: fenceData{Generation: decimal(selection.Scope.AssignmentGeneration), Revision: &revision},
			State: "open", InventoryDigest: observed.InventoryDigest, UnresolvedCount: &unresolved})
		if err == nil && wireIDPattern.MatchString(observed.SnapshotID) && validSnapshotTime(observed.MeasuredAt) && !observed.ReadAt.Before(observed.MeasuredAt) {
			result.Result = statusevidence.Confirmed
			result.Value = &wireValue{SnapshotID: observed.SnapshotID, MeasuredAt: timestamp{observed.MeasuredAt}, ReadAt: timestamp{observed.ReadAt}, Data: data}
		}
		return result
	}
	readback, err := ReadFencedApprovedWorkloadPlan(ctx, selection, o.store, o.directMaterials[selection.Target.TargetID], before,
		func(ctx context.Context, query WorkloadFenceQuery, _ WorkloadPlanMaterialObservation) (WorkloadFenceObservation, error) {
			return o.fence(ctx, query)
		})
	if err != nil {
		return result
	}
	if readback == nil {
		result.Result = statusevidence.MissingOrMismatch
	} else {
		result.Result, result.Value = statusevidence.Confirmed, readback.value
	}
	return result
}

func approvedPlanValue(plan ApprovedWorkloadPlan, selection WorkloadProfileQuery) *wireValue {
	if selection.ProfileID == "" {
		selection.ProfileID = plan.Selection.ProfileID
	}
	if plan.Selection != selection || !validSnapshotTime(plan.ApprovedAt) || !validSnapshotTime(plan.ReadAt) || plan.ReadAt.Before(plan.ApprovedAt) {
		return nil
	}
	canonical, err := CanonicalApprovedWorkloadPlan(plan)
	if err != nil || !bytes.Equal(plan.Data, canonical) {
		return nil
	}
	approved, read := plan.ApprovedAt.UTC(), plan.ReadAt.UTC()
	identity, err := json.Marshal(struct {
		Selection  WorkloadProfileQuery
		Data       json.RawMessage
		ApprovedAt time.Time
	}{plan.Selection, canonical, approved})
	if err != nil {
		return nil
	}
	digest := sha256.Sum256(identity)
	return &wireValue{SnapshotID: "plan-" + hex.EncodeToString(digest[:]),
		MeasuredAt: timestamp{approved}, ReadAt: timestamp{read}, Data: canonical}
}

func planOwnerUnavailable(w http.ResponseWriter) {
	http.Error(w, "workload plan authority unavailable", http.StatusServiceUnavailable)
}

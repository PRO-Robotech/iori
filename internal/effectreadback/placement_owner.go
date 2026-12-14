// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/placementseal"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

type placementOwner struct {
	installation string
	timeout      time.Duration
	profiles     map[wireAddress]*fixedPlacement
}

// PlacementSealer атомарно сохраняет факты размещения, отклоняя изменения ранее сохранённых фактов.
type PlacementSealer interface {
	Seal(context.Context, string, []placementseal.Binding) error
}

// NewPlacementOwner закрепляет топологию перед запуском планирования и чтения размещения.
// Слушатель должен требовать и проверять клиентские сертификаты.
func NewPlacementOwner(ctx context.Context, installation string, timeout time.Duration, profiles []FixedPlacementProfile, seal PlacementSealer) (http.Handler, error) {
	owner, err := newPlacementOwner(ctx, installation, timeout, profiles, seal)
	if err != nil {
		return nil, err
	}
	return owner, nil
}

func newPlacementOwner(ctx context.Context, installation string, timeout time.Duration, profiles []FixedPlacementProfile, seal PlacementSealer) (*placementOwner, error) {
	if timeout == 0 {
		timeout = 2 * time.Second
	}
	if seal == nil || !wireIDPattern.MatchString(installation) || timeout < 0 || timeout > 3*time.Second {
		return nil, errOwnerConfig
	}
	compiled, err := compileFixedPlacement(profiles)
	if err != nil {
		return nil, err
	}
	bindings, err := fixedPlacementBindings(compiled)
	if err != nil {
		return nil, fmt.Errorf("compute fixed placement seal: %w", err)
	}
	if err := seal.Seal(ctx, installation, bindings); err != nil {
		return nil, fmt.Errorf("seal fixed placement: %w", err)
	}
	return &placementOwner{installation: installation, timeout: timeout, profiles: compiled}, nil
}

func (o *placementOwner) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	path := r.URL.EscapedPath()
	if (path != assignmentPlanPath && path != placementPath) || r.URL.ForceQuery || r.URL.RawQuery != "" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	peer := placementOwnerPeer(r)
	if peer == "" {
		writePlacementError(w, http.StatusForbidden)
		return
	}
	if !workloadJSONRequest(r) {
		http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
		return
	}
	if r.ContentLength > maxOwnerBodyBytes {
		writePlacementError(w, http.StatusRequestEntityTooLarge)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), o.timeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	responseControl := http.NewResponseController(w)
	_ = responseControl.SetReadDeadline(deadline)
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxOwnerBodyBytes))
	var limit *http.MaxBytesError
	switch {
	case ctx.Err() != nil || !time.Now().Before(deadline):
		http.Error(w, "placement request expired", http.StatusRequestTimeout)
		return
	case errors.As(err, &limit):
		writePlacementError(w, http.StatusRequestEntityTooLarge)
		return
	case err != nil:
		writePlacementError(w, http.StatusBadRequest)
		return
	}

	encoded, status := o.reply(ctx, path, peer, body)
	if status != http.StatusOK {
		writePlacementError(w, status)
		return
	}
	_ = responseControl.SetWriteDeadline(deadline)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(encoded)
}

func (o *placementOwner) reply(ctx context.Context, path, peer string, body []byte) ([]byte, int) {
	var reply any
	var status int
	if path == assignmentPlanPath {
		reply, status = o.plan(ctx, peer, body)
	} else {
		reply, status = o.resolve(ctx, peer, body)
	}
	if status != http.StatusOK {
		return nil, status
	}
	encoded, err := json.Marshal(reply)
	if err != nil || ctx.Err() != nil {
		return nil, http.StatusServiceUnavailable
	}
	if len(encoded) > maxOwnerBodyBytes {
		return nil, http.StatusRequestEntityTooLarge
	}
	return encoded, http.StatusOK
}

func placementOwnerPeer(r *http.Request) string {
	if r.TLS == nil || !ownerhttp.PeerValidAt(*r.TLS, time.Now()) {
		return ""
	}
	leaf := r.TLS.PeerCertificates[0]
	if len(leaf.URIs) != 1 || leaf.URIs[0] == nil {
		return ""
	}
	peer := leaf.URIs[0].String()
	if !ownerhttp.ValidPeerURI(peer) || !ownerhttp.MatchesPeerURI(leaf, peer) {
		return ""
	}
	return peer
}

func writePlacementError(w http.ResponseWriter, status int) {
	message := "invalid placement request"
	switch status {
	case http.StatusForbidden:
		message = "forbidden"
	case http.StatusRequestEntityTooLarge:
		message = "placement packet too large"
	case http.StatusServiceUnavailable:
		message = "placement authority unavailable"
	}
	http.Error(w, message, status)
}

type assignmentOwnerRequest struct {
	Version     int                      `json:"version"`
	RequestID   string                   `json:"requestId"`
	Scope       assignmentPlanReplyScope `json:"scope"`
	State       json.RawMessage          `json:"state"`
	StateDigest string                   `json:"stateDigest"`
}

func (o *placementOwner) plan(ctx context.Context, peer string, body []byte) (assignmentPlanResponse, int) {
	var packet assignmentOwnerRequest
	if decodeObject(body, &packet) != nil || packet.Version != 1 || !jwsv1.ValidJTI(packet.RequestID) ||
		!wireDigestPattern.MatchString(packet.StateDigest) {
		return assignmentPlanResponse{}, http.StatusBadRequest
	}
	scope, ok := placementAssignmentScope(packet.Scope)
	if !ok {
		return assignmentPlanResponse{}, http.StatusBadRequest
	}
	profile := o.profiles[scope.Address]
	if scope.InstallationID != o.installation || profile == nil || !profile.canRead(peer) {
		return assignmentPlanResponse{}, http.StatusForbidden
	}
	state, ok := decodePlacementAssignmentState(packet.State, packet.StateDigest, scope)
	if !ok {
		return assignmentPlanResponse{}, http.StatusBadRequest
	}
	if ctx.Err() != nil {
		return assignmentPlanResponse{}, http.StatusServiceUnavailable
	}
	outcome, targets, ok := profile.plan(scope, state)
	if !ok || len(targets) > store.MaxFenceTargets || (outcome != "complete" && outcome != "outdated") ||
		(scope.PinnedTargetsDigest == "" && (outcome != "complete" || len(targets) == 0)) {
		return assignmentPlanResponse{}, http.StatusServiceUnavailable
	}
	targets, ok = store.SortedFenceTargets(targets)
	if !ok {
		return assignmentPlanResponse{}, http.StatusServiceUnavailable
	}
	return assignmentPlanResponse{Version: packet.Version, RequestID: packet.RequestID, Scope: packet.Scope,
		StateDigest: packet.StateDigest, Outcome: outcome, Targets: targets}, http.StatusOK
}

func (o *placementOwner) resolve(ctx context.Context, peer string, body []byte) (placementResponse, int) {
	var packet placementRequest
	if decodeObject(body, &packet) != nil || packet.Version != 1 || !jwsv1.ValidJTI(packet.RequestID) ||
		len(packet.Items) == 0 || len(packet.Items) > maxBatchItems || !validPlacementReadScope(packet.Scope) {
		return placementResponse{}, http.StatusBadRequest
	}
	profile := o.profiles[packet.Scope.Address]
	if packet.Scope.InstallationID != o.installation || profile == nil || !profile.canRead(peer) {
		return placementResponse{}, http.StatusForbidden
	}
	items, ok := decodePlacementReadItems(ctx, packet)
	if ctx.Err() != nil {
		return placementResponse{}, http.StatusServiceUnavailable
	}
	if !ok {
		return placementResponse{}, http.StatusBadRequest
	}
	results := make([]placementSelection, 0, len(items))
	for _, input := range items {
		target, coverage, found := profile.resolve(packet.Scope, input.item)
		if !found || ctx.Err() != nil || target.Kind != targetClass(input.item.Kind) || !referencePattern.MatchString(target.TargetID) {
			return placementResponse{}, http.StatusServiceUnavailable
		}
		result := placementSelection{ItemID: input.item.ID, SelectorDigest: input.digest, Target: target}
		if input.item.Kind == statusevidence.KindRetiredWorkload {
			if !wireDigestPattern.MatchString(coverage) {
				return placementResponse{}, http.StatusServiceUnavailable
			}
			result.CoverageDigest = &coverage
		} else if coverage != "" {
			return placementResponse{}, http.StatusServiceUnavailable
		}
		results = append(results, result)
	}
	return placementResponse{Version: packet.Version, RequestID: packet.RequestID, Scope: packet.Scope, Results: results}, http.StatusOK
}

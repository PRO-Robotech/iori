// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"strconv"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

// RuntimeBindingPath checks exact workload bindings at the private Iori owner.
const RuntimeBindingPath = "/v1/check-workload-vault-bindings"

const (
	maxRuntimeBindingRequest  = 32 << 10
	maxRuntimeBindingResponse = 2 << 10
)

type runtimeBindingAccess map[string]map[RuntimeBindingIdentity]string

type runtimeBindingPacket struct {
	Version int `json:"version"`
	RuntimeBindingRequest
}

type runtimeBindingReply struct {
	Version       int    `json:"version"`
	AttemptID     string `json:"attemptId"`
	RequestDigest string `json:"requestDigest"`
	Result        string `json:"result"`
}

func configuredRuntimeBindings(peers map[string]struct{}, projects map[RoleProject]struct{}, enrollments []RuntimeBindingEnrollment,
	nativeEnrollment bool,
) (runtimeBindingAccess, bool) {
	access := make(runtimeBindingAccess)
	seen := make(map[RuntimeBindingIdentity]struct{}, len(enrollments))
	for _, enrollment := range enrollments {
		identity := enrollment.Identity
		_, allowed := projects[RoleProject{AccountID: identity.AccountID, ProjectID: identity.ProjectID}]
		if _, duplicate := seen[identity]; duplicate || !allowed || !identity.valid() || len(enrollment.CallerURIs) == 0 ||
			(enrollment.TargetID != "" && !jwsv1.ValidID(enrollment.TargetID)) {
			return nil, false
		}
		if nativeEnrollment && !validNativeWorkload(identity) {
			return nil, false
		}
		seen[identity] = struct{}{}
		for _, caller := range enrollment.CallerURIs {
			if _, allowed := peers[caller]; !allowed {
				return nil, false
			}
			if access[caller] == nil {
				access[caller] = make(map[RuntimeBindingIdentity]string)
			}
			if _, duplicate := access[caller][identity]; duplicate {
				return nil, false
			}
			access[caller][identity] = enrollment.TargetID
		}
	}
	return access, true
}

func (h *projectionAuthorityHandler) serveRuntimeBindings(ctx context.Context, w http.ResponseWriter, state *tls.ConnectionState,
	peer string, raw []byte,
) {
	var packet runtimeBindingPacket
	if !jwsv1.DecodeCanonical(raw, &packet) || packet.Version != projectionAuthorityVersion || !packet.RuntimeBindingRequest.valid() {
		projectionAuthorityError(w, http.StatusBadRequest)
		return
	}
	identity := packet.identity()
	_, allowed := h.workloads[peer][identity]
	native := h.isNativeWorkloadPeer(peer)
	if native {
		allowed = validNativeRuntimeIdentity(identity)
	}
	if !allowed || packet.InstallationID != h.authority.profile.InstallationID ||
		packet.VaultProfileDigest != h.authority.profile.VaultProfileDigest || packet.Scope.VaultNamespace != h.workloadVaultNamespace {
		projectionAuthorityError(w, http.StatusForbidden)
		return
	}
	expiresAt, current, err := h.checkWorkloadEnrollment(ctx, identity)
	var job bool
	if err == nil && current && native {
		current, job, err = h.checkNativeBindingTarget(ctx, packet.RuntimeBindingRequest, identity)
	}
	allowed = false
	var denial string
	if err == nil && current {
		allowed, denial, err = h.authority.authorizeRuntimeBindings(ctx, packet.RuntimeBindingRequest)
	}
	if err == nil && allowed && job {
		confirmed, _, readErr := h.checkNativeJobBindingTarget(ctx, packet.RuntimeBindingRequest, identity)
		allowed, err = confirmed, readErr
	}
	if errors.Is(err, vaultkv.ErrInvalid) {
		projectionAuthorityError(w, http.StatusBadRequest)
		return
	}
	if err != nil {
		projectionAuthorityError(w, http.StatusServiceUnavailable)
		return
	}
	result := projectionAuthorityDenied
	if ctx.Err() == nil && (expiresAt.IsZero() || time.Now().Before(expiresAt)) {
		if allowed {
			result = projectionAuthorityEligible
		} else if denial != "" && h.observeUseDenial != nil {
			h.observeUseDenial(denial)
		}
	}
	h.writeReply(ctx, w, state, runtimeBindingReply{
		Version: packet.Version, AttemptID: packet.AttemptID, RequestDigest: taggedSHA256(raw), Result: result,
	}, maxRuntimeBindingResponse)
}

func (h *projectionAuthorityHandler) checkNativeBindingTarget(ctx context.Context, input RuntimeBindingRequest,
	identity RuntimeBindingIdentity,
) (bool, bool, error) {
	target, err := h.nativeWorkloads.Read(ctx, identity)
	if err != nil || ctx.Err() != nil {
		return false, false, vaultkv.ErrUnavailable
	}
	if target == nil {
		if h.nativeWorkloads.ReadJobBindingTarget != nil {
			return h.checkNativeJobBindingTarget(ctx, input, identity)
		}
		return false, false, nil
	}
	request := workloadTargetRequest{Identity: identity, TargetID: h.nativeWorkloads.TargetID}
	if proto.Size(target) > maxWorkloadTargetProto || !validWorkloadTarget(target, request) {
		return false, false, vaultkv.ErrUnavailable
	}
	summary := target.GetTarget()
	if strconv.FormatInt(summary.GetGeneration(), 10) != input.Scope.AssignmentGeneration ||
		strconv.FormatInt(summary.GetRevision(), 10) != input.Scope.Revision {
		return false, false, vaultkv.ErrUnavailable
	}
	return summary.GetMode() == "active" && target.GetPlanState() == "usable" && target.GetCurrent() != nil, false, nil
}

func (h *projectionAuthorityHandler) checkNativeJobBindingTarget(ctx context.Context, input RuntimeBindingRequest,
	identity RuntimeBindingIdentity,
) (bool, bool, error) {
	target, err := h.nativeWorkloads.ReadJobBindingTarget(ctx, identity)
	if err != nil || ctx.Err() != nil {
		return false, false, vaultkv.ErrUnavailable
	}
	if target == nil {
		return false, false, nil
	}
	request := databaseTargetRequest{TargetID: h.nativeWorkloads.JobTargetID,
		Address: databaseTargetAddress{NativeWorkloadApplication: NativeWorkloadApplication{
			AccountID: identity.AccountID, ProjectID: identity.ProjectID, ApplicationID: identity.ApplicationID},
			EnvironmentID: identity.EnvironmentID}}
	if proto.Size(target) > maxWorkloadTargetProto || !validJobTarget(target, request) {
		return false, false, vaultkv.ErrUnavailable
	}
	summary, live := target.GetTarget(), target.GetLiveWorkloadIdentity()
	component := target.GetCurrent().GetSpec().GetComponents()[0]
	if strconv.FormatInt(summary.GetGeneration(), 10) != input.Scope.AssignmentGeneration ||
		strconv.FormatInt(summary.GetRevision(), 10) != input.Scope.Revision || component.GetComponentId() != identity.ComponentID ||
		live.GetClusterId() != identity.ClusterID || live.GetClientId() != identity.ClientID || "service_account:"+live.GetServiceAccountId() != identity.SubjectID {
		return false, false, nil
	}
	type bindingKey struct{ kind, id, version, key string }
	accepted := make(map[bindingKey]int, len(component.GetBindings()))
	for _, binding := range component.GetBindings() {
		accepted[bindingKey{binding.GetKind(), binding.GetRef().GetId(), binding.GetRef().GetVersion(), binding.GetKey()}]++
	}
	if len(input.Bindings) != len(component.GetBindings()) {
		return false, false, nil
	}
	for _, binding := range input.Bindings {
		key := bindingKey{binding.Kind, binding.ResourceID, binding.Version, binding.Key}
		if accepted[key] == 0 {
			return false, false, nil
		}
		accepted[key]--
	}
	return true, true, nil
}

// RuntimeBindingClient obtains a fresh decision for the entire sealed set over
// the pinned Iori mTLS endpoint.
type RuntimeBindingClient struct {
	client *ownerhttp.Client
}

func NewRuntimeBindingClient(cfg ownerhttp.Config) (*RuntimeBindingClient, error) {
	client, err := newProjectionAuthorityTransport(cfg, RuntimeBindingPath, maxRuntimeBindingResponse)
	if err != nil {
		return nil, err
	}
	return &RuntimeBindingClient{client: client}, nil
}

// AuthorizeRuntimeBindings returns false without error on a definite denial
// bound to this exact request. Unverifiable decisions return an error.
func (c *RuntimeBindingClient) AuthorizeRuntimeBindings(ctx context.Context, input RuntimeBindingRequest) (bool, error) {
	if c == nil || c.client == nil || ctx.Err() != nil {
		return false, vaultkv.ErrUnavailable
	}
	if !input.valid() {
		return false, vaultkv.ErrInvalid
	}
	body, err := projectionAuthorityJSON(runtimeBindingPacket{Version: projectionAuthorityVersion, RuntimeBindingRequest: input})
	if err != nil {
		return false, vaultkv.ErrUnavailable
	}
	raw, err := c.client.Post(ctx, body)
	var reply runtimeBindingReply
	if err != nil || !jwsv1.DecodeCanonical(raw, &reply) || reply.Version != projectionAuthorityVersion ||
		reply.AttemptID != input.AttemptID || reply.RequestDigest != taggedSHA256(body) || ctx.Err() != nil {
		return false, vaultkv.ErrUnavailable
	}
	switch reply.Result {
	case projectionAuthorityEligible:
		return true, nil
	case projectionAuthorityDenied:
		return false, nil
	default:
		return false, vaultkv.ErrUnavailable
	}
}

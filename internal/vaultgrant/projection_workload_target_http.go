// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// WorkloadTargetPath serves the selected workload's declarative target state.
const WorkloadTargetPath = "/v1/read-workload-vault-target"

const (
	maxWorkloadTargetRequest = 4 << 10
	// The public spec request is limited to 256 KiB. This bound also accommodates
	// the server's target inventory and snapshot metadata.
	maxWorkloadTargetProto    = 512 << 10
	maxWorkloadTargetResponse = 4*((maxWorkloadTargetProto+2)/3) + 1024
	workloadTargetCurrent     = "current"
	workloadTargetWithdrawn   = "withdrawn"
)

// ErrWorkloadTargetWithdrawn is a verified decision that the enrolled target no
// longer has an eligible enrollment, registration or assignment.
var ErrWorkloadTargetWithdrawn = errors.New("workload Vault target withdrawn")

// WorkloadTargetReader supplies the current accepted target for a previously
// authenticated workload enrollment. It returns nil without error only when
// the authoritative registration or assignment is absent or revoked.
type WorkloadTargetReader interface {
	ReadVaultWorkloadTarget(ctx context.Context, address store.Address, componentID, targetID string) (*ioriv1.ControllerTarget, error)
}

type workloadTargetRequest struct {
	Version            int                    `json:"version"`
	InstallationID     string                 `json:"installationId"`
	VaultProfileDigest string                 `json:"vaultProfileDigest"`
	AttemptID          string                 `json:"attemptId"`
	Identity           RuntimeBindingIdentity `json:"identity"`
	TargetID           string                 `json:"targetId"`
}

func (r workloadTargetRequest) valid() bool {
	return r.Version == projectionAuthorityVersion && jwsv1.ValidID(r.InstallationID) &&
		sha256Tag.MatchString(r.VaultProfileDigest) && r.Identity.valid() && jwsv1.ValidID(r.TargetID)
}

func (r workloadTargetRequest) address() store.Address {
	identity := r.Identity
	return store.Address{AccountID: identity.AccountID, ProjectID: identity.ProjectID,
		ApplicationID: identity.ApplicationID, EnvironmentID: identity.EnvironmentID}
}

type workloadTargetReply struct {
	Version       int    `json:"version"`
	AttemptID     string `json:"attemptId"`
	RequestDigest string `json:"requestDigest"`
	Result        string `json:"result"`
	Target        []byte `json:"target,omitempty"`
}

func (h *projectionAuthorityHandler) serveWorkloadTarget(ctx context.Context, w http.ResponseWriter, state *tls.ConnectionState,
	peer string, raw []byte,
) {
	var request workloadTargetRequest
	if !jwsv1.DecodeCanonical(raw, &request) || !request.valid() || !jwsv1.ValidJTI(request.AttemptID) {
		projectionAuthorityError(w, http.StatusBadRequest)
		return
	}
	targetID, allowed := h.workloads[peer][request.Identity]
	native := h.isNativeWorkloadPeer(peer) || h.isWorkloadTargetReader(peer)
	if native {
		targetID, allowed = h.nativeWorkloads.TargetID, validNativeRuntimeIdentity(request.Identity)
	}
	if !allowed || targetID != request.TargetID || request.InstallationID != h.authority.profile.InstallationID ||
		request.VaultProfileDigest != h.authority.profile.VaultProfileDigest {
		projectionAuthorityError(w, http.StatusForbidden)
		return
	}
	expiresAt, current, err := h.checkWorkloadEnrollment(ctx, request.Identity)
	var target *ioriv1.ControllerTarget
	if err == nil && current {
		if native {
			target, err = h.nativeWorkloads.Read(ctx, request.Identity)
		} else {
			target, err = h.workloadTargets.ReadVaultWorkloadTarget(ctx, request.address(), request.Identity.ComponentID, request.TargetID)
		}
	}
	if err != nil || ctx.Err() != nil {
		projectionAuthorityError(w, http.StatusServiceUnavailable)
		return
	}
	if native && target.GetTarget().GetMode() == "active" && target.GetPlanState() == "usable" && target.GetCurrent() != nil {
		checkedExpiry, enrolled, err := h.checkWorkloadEnrollment(ctx, request.Identity)
		if err != nil || ctx.Err() != nil {
			projectionAuthorityError(w, http.StatusServiceUnavailable)
			return
		}
		if !enrolled {
			target = nil
		} else {
			if checkedExpiry.Before(expiresAt) {
				expiresAt = checkedExpiry
			}
			target = proto.CloneOf(target)
			target.LiveWorkloadIdentity = &ioriv1.LiveWorkloadIdentity{
				ClusterId: request.Identity.ClusterID, ServiceAccountId: strings.TrimPrefix(request.Identity.SubjectID, "service_account:"),
				ClientId: request.Identity.ClientID, Audience: h.nativeWorkloadAudience, ExpiresAt: timestamppb.New(expiresAt),
			}
		}
	}
	reply := workloadTargetReply{Version: request.Version, AttemptID: request.AttemptID, RequestDigest: taggedSHA256(raw)}
	if target == nil || (!expiresAt.IsZero() && !time.Now().Before(expiresAt)) {
		reply.Result = workloadTargetWithdrawn
		h.writeReply(ctx, w, state, reply, maxWorkloadTargetResponse)
		return
	}
	if proto.Size(target) > maxWorkloadTargetProto {
		projectionAuthorityError(w, http.StatusServiceUnavailable)
		return
	}
	encoded, err := (proto.MarshalOptions{Deterministic: true}).Marshal(target)
	if err != nil || decodeWorkloadTarget(encoded, request) == nil {
		projectionAuthorityError(w, http.StatusServiceUnavailable)
		return
	}
	reply.Result, reply.Target = workloadTargetCurrent, encoded
	h.writeReply(ctx, w, state, reply, maxWorkloadTargetResponse)
}

// WorkloadTargetClient is scoped to one enrolled identity and protected target.
type WorkloadTargetClient struct {
	client  *ownerhttp.Client
	request workloadTargetRequest
}

func NewWorkloadTargetClient(cfg ownerhttp.Config, installation, vaultProfileDigest string, identity RuntimeBindingIdentity,
	targetID string,
) (*WorkloadTargetClient, error) {
	request := workloadTargetRequest{Version: projectionAuthorityVersion, InstallationID: installation,
		VaultProfileDigest: vaultProfileDigest, Identity: identity, TargetID: targetID}
	if !request.valid() {
		return nil, vaultkv.ErrInvalid
	}
	client, err := newProjectionAuthorityTransport(cfg, WorkloadTargetPath, maxWorkloadTargetResponse)
	if err != nil {
		return nil, err
	}
	return &WorkloadTargetClient{client: client, request: request}, nil
}

// GetTarget reads the pinned Environment with a new challenge. An authenticated
// withdrawal is distinct from an unavailable target read.
func (c *WorkloadTargetClient) GetTarget(ctx context.Context, environmentID string) (*ioriv1.ControllerTarget, error) {
	if c == nil || c.client == nil || ctx == nil || ctx.Err() != nil {
		return nil, vaultkv.ErrUnavailable
	}
	request := c.request
	if environmentID != request.Identity.EnvironmentID {
		return nil, vaultkv.ErrInvalid
	}
	attempt, err := uuid.NewRandom()
	if err != nil {
		return nil, vaultkv.ErrUnavailable
	}
	request.AttemptID = attempt.String()
	body, err := projectionAuthorityJSON(request)
	if err != nil {
		return nil, vaultkv.ErrUnavailable
	}
	raw, err := c.client.Post(ctx, body)
	var reply workloadTargetReply
	if err != nil || !jwsv1.DecodeCanonical(raw, &reply) || reply.Version != request.Version ||
		reply.AttemptID != request.AttemptID || reply.RequestDigest != taggedSHA256(body) || ctx.Err() != nil {
		return nil, vaultkv.ErrUnavailable
	}
	if reply.Result == workloadTargetWithdrawn && reply.Target == nil {
		return nil, ErrWorkloadTargetWithdrawn
	}
	if reply.Result != workloadTargetCurrent {
		return nil, vaultkv.ErrUnavailable
	}
	target := decodeWorkloadTarget(reply.Target, request)
	if target == nil || ctx.Err() != nil {
		return nil, vaultkv.ErrUnavailable
	}
	return target, nil
}

// Deterministic protobuf preserves full-width revision and generation values.
// The round trip drops unknown fields and rejects any noncanonical wire data.
func decodeWorkloadTarget(raw []byte, request workloadTargetRequest) *ioriv1.ControllerTarget {
	if len(raw) == 0 || len(raw) > maxWorkloadTargetProto {
		return nil
	}
	target := new(ioriv1.ControllerTarget)
	if err := (proto.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(raw, target); err != nil {
		return nil
	}
	canonical, err := (proto.MarshalOptions{Deterministic: true}).Marshal(target)
	if err != nil || !bytes.Equal(raw, canonical) || !validWorkloadTarget(target, request) {
		return nil
	}
	return target
}

func validWorkloadTarget(target *ioriv1.ControllerTarget, request workloadTargetRequest) bool {
	summary := target.GetTarget()
	address := summary.GetAddress()
	want := request.address()
	if address.GetAccountId() != want.AccountID || address.GetProjectId() != want.ProjectID ||
		address.GetApplicationId() != want.ApplicationID || address.GetEnvironmentId() != want.EnvironmentID ||
		summary.GetGeneration() < 1 || (summary.GetMode() != "active" && summary.GetMode() != "pending_barrier") ||
		(summary.Revision != nil && summary.GetRevision() < 1) ||
		(target.GetPlanState() != "usable" && target.GetPlanState() != "outdated") ||
		target.GetTrustedBuildState() != nil || target.GetActiveTrustedBuildBarrier() != nil ||
		len(target.GetRouteRetirements()) != 0 || len(target.GetWorkloadRetirements()) != 0 || target.GetMoreWorkloadRetirements() ||
		len(target.GetProtectedTargets()) > store.MaxFenceTargets {
		return false
	}
	if identity := target.GetLiveWorkloadIdentity(); identity != nil {
		if !validNativeRuntimeIdentity(request.Identity) || summary.GetMode() != "active" || target.GetPlanState() != "usable" ||
			target.GetCurrent() == nil || identity.GetClusterId() != request.Identity.ClusterID ||
			"service_account:"+identity.GetServiceAccountId() != request.Identity.SubjectID ||
			identity.GetClientId() != request.Identity.ClientID || !validNativeWorkloadAudience(identity.GetAudience()) ||
			identity.GetExpiresAt().CheckValid() != nil || !time.Now().Before(identity.GetExpiresAt().AsTime()) {
			return false
		}
	}
	inventory := make([]store.FenceTarget, 0, len(target.GetProtectedTargets()))
	for _, item := range target.GetProtectedTargets() {
		inventory = append(inventory, store.FenceTarget{Kind: item.GetKind(), TargetID: item.GetTargetId()})
	}
	canonical, digest, valid := store.CanonicalFenceTargets(inventory)
	if !valid || digest != target.GetProtectedTargetsDigest() || !slices.Equal(inventory, canonical) {
		return false
	}
	current := target.GetCurrent()
	if summary.GetMode() == "pending_barrier" || target.GetPlanState() == "outdated" || summary.Revision == nil {
		return current == nil
	}
	if !slices.Contains(inventory, store.FenceTarget{Kind: "workloads", TargetID: request.TargetID}) ||
		current.GetRevision() != summary.GetRevision() {
		return false
	}
	normalized, err := spec.NormalizeV1(current.GetSpec(), current.GetNormalizationVersion())
	return err == nil && normalized.Digest == current.GetSpecDigest() && proto.Equal(normalized.Spec, current.GetSpec()) &&
		slices.ContainsFunc(current.GetSpec().GetComponents(), func(component *ioriv1.ComponentSpec) bool {
			return component.GetComponentId() == request.Identity.ComponentID &&
				(component.GetKind() == "web" || component.GetKind() == "worker")
		})
}

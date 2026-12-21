// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"bytes"
	"context"
	"crypto/tls"
	"net/http"
	"slices"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// DatabaseTargetPath serves a live, installed database workload target to the
// private workload runtime and enrolled database qualification peers.
const DatabaseTargetPath = "/v1/read-database-workload-target"

type databaseTargetAddress struct {
	NativeWorkloadApplication
	EnvironmentID string `json:"environmentId"`
}

func (a databaseTargetAddress) valid() bool {
	return a.NativeWorkloadApplication.Valid() && jwsv1.ValidEnvironmentID(a.EnvironmentID)
}

func (a databaseTargetAddress) storeAddress() store.Address {
	return store.Address{
		AccountID: a.AccountID, ProjectID: a.ProjectID, ApplicationID: a.ApplicationID, EnvironmentID: a.EnvironmentID,
	}
}

type databaseTargetRequest struct {
	Version            int                   `json:"version"`
	InstallationID     string                `json:"installationId"`
	VaultProfileDigest string                `json:"vaultProfileDigest"`
	TargetID           string                `json:"targetId"`
	AttemptID          string                `json:"attemptId"`
	Address            databaseTargetAddress `json:"address"`
}

func (r databaseTargetRequest) validPins() bool {
	return r.Version == projectionAuthorityVersion && jwsv1.ValidID(r.InstallationID) &&
		sha256Tag.MatchString(r.VaultProfileDigest) && jwsv1.ValidID(r.TargetID)
}

func (h *projectionAuthorityHandler) serveDatabaseTarget(ctx context.Context, w http.ResponseWriter, state *tls.ConnectionState, raw []byte) {
	h.serveInstalledNativeTarget(ctx, w, state, raw, h.nativeWorkloads.TargetID, h.nativeWorkloads.ReadDatabaseTarget, decodeDatabaseTarget)
}

type installedNativeTargetReader func(context.Context, store.Address) (*ioriv1.ControllerTarget, error)
type installedNativeTargetDecoder func([]byte, databaseTargetRequest) *ioriv1.ControllerTarget

func (h *projectionAuthorityHandler) serveInstalledNativeTarget(ctx context.Context, w http.ResponseWriter, state *tls.ConnectionState,
	raw []byte, targetID string, read installedNativeTargetReader, decode installedNativeTargetDecoder,
) {
	var request databaseTargetRequest
	if !jwsv1.DecodeCanonical(raw, &request) || !request.validPins() || !jwsv1.ValidJTI(request.AttemptID) || !request.Address.valid() {
		projectionAuthorityError(w, http.StatusBadRequest)
		return
	}
	if request.InstallationID != h.authority.profile.InstallationID || request.VaultProfileDigest != h.authority.profile.VaultProfileDigest ||
		request.TargetID != targetID {
		projectionAuthorityError(w, http.StatusForbidden)
		return
	}
	if ctx.Err() != nil {
		projectionAuthorityError(w, http.StatusServiceUnavailable)
		return
	}
	target, err := read(ctx, request.Address.storeAddress())
	if err != nil || ctx.Err() != nil {
		projectionAuthorityError(w, http.StatusServiceUnavailable)
		return
	}
	reply := workloadTargetReply{Version: request.Version, AttemptID: request.AttemptID, RequestDigest: taggedSHA256(raw)}
	if target == nil {
		reply.Result = workloadTargetWithdrawn
	} else {
		if target.GetLiveWorkloadIdentity().GetAudience() != h.nativeWorkloadAudience || proto.Size(target) > maxWorkloadTargetProto {
			projectionAuthorityError(w, http.StatusServiceUnavailable)
			return
		}
		encoded, err := (proto.MarshalOptions{Deterministic: true}).Marshal(target)
		if err != nil || decode(encoded, request) == nil {
			projectionAuthorityError(w, http.StatusServiceUnavailable)
			return
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, target.GetLiveWorkloadIdentity().GetExpiresAt().AsTime())
		defer cancel()
		reply.Result, reply.Target = workloadTargetCurrent, encoded
	}
	h.writeReply(ctx, w, state, reply, maxWorkloadTargetResponse)
}

// DatabaseTargetClient reads one exact Environment from the pinned authority.
type DatabaseTargetClient struct {
	client  *ownerhttp.Client
	request databaseTargetRequest
}

func NewDatabaseTargetClient(cfg ownerhttp.Config, installation, vaultProfileDigest, targetID string) (*DatabaseTargetClient, error) {
	request := databaseTargetRequest{Version: projectionAuthorityVersion, InstallationID: installation,
		VaultProfileDigest: vaultProfileDigest, TargetID: targetID}
	if !request.validPins() {
		return nil, vaultkv.ErrInvalid
	}
	client, err := newProjectionAuthorityTransport(cfg, DatabaseTargetPath, maxWorkloadTargetResponse)
	if err != nil {
		return nil, err
	}
	return &DatabaseTargetClient{client: client, request: request}, nil
}

// ReadDatabaseTarget distinguishes an authenticated withdrawal from an
// unavailable or unusable response.
func (c *DatabaseTargetClient) ReadDatabaseTarget(ctx context.Context, address store.Address) (*ioriv1.ControllerTarget, error) {
	if c == nil {
		return nil, vaultkv.ErrUnavailable
	}
	return readInstalledNativeTarget(ctx, c.client, c.request, address, decodeDatabaseTarget)
}

func readInstalledNativeTarget(ctx context.Context, client *ownerhttp.Client, request databaseTargetRequest, address store.Address,
	decode installedNativeTargetDecoder,
) (*ioriv1.ControllerTarget, error) {
	if client == nil || ctx == nil || ctx.Err() != nil {
		return nil, vaultkv.ErrUnavailable
	}
	request.Address = databaseTargetAddress{
		NativeWorkloadApplication: NativeWorkloadApplication{
			AccountID: address.AccountID, ProjectID: address.ProjectID, ApplicationID: address.ApplicationID,
		},
		EnvironmentID: address.EnvironmentID,
	}
	if !request.Address.valid() {
		return nil, vaultkv.ErrUnavailable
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
	raw, err := client.Post(ctx, body)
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
	target := decode(reply.Target, request)
	if target == nil || ctx.Err() != nil {
		return nil, vaultkv.ErrUnavailable
	}
	return target, nil
}

func decodeDatabaseTarget(raw []byte, request databaseTargetRequest) *ioriv1.ControllerTarget {
	return decodeInstalledNativeTarget(raw, request, validDatabaseTarget)
}

func decodeInstalledNativeTarget(raw []byte, request databaseTargetRequest,
	valid func(*ioriv1.ControllerTarget, databaseTargetRequest) bool,
) *ioriv1.ControllerTarget {
	if len(raw) == 0 || len(raw) > maxWorkloadTargetProto {
		return nil
	}
	target := new(ioriv1.ControllerTarget)
	if err := (proto.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(raw, target); err != nil {
		return nil
	}
	canonical, err := (proto.MarshalOptions{Deterministic: true}).Marshal(target)
	if err != nil || !bytes.Equal(raw, canonical) || !valid(target, request) {
		return nil
	}
	return target
}

func validDatabaseTarget(target *ioriv1.ControllerTarget, request databaseTargetRequest) bool {
	summary, current := target.GetTarget(), target.GetCurrent()
	address := summary.GetAddress()
	if request.Address.storeAddress() != (store.Address{
		AccountID: address.GetAccountId(), ProjectID: address.GetProjectId(), ApplicationID: address.GetApplicationId(),
		EnvironmentID: address.GetEnvironmentId(),
	}) || summary.GetGeneration() != 1 || summary.GetMode() != "active" || summary.GetRevision() <= 0 ||
		current.GetRevision() != summary.GetRevision() || target.GetPlanState() != "usable" ||
		len(target.GetRouteRetirements()) != 0 || len(target.GetWorkloadRetirements()) != 0 || target.GetMoreWorkloadRetirements() ||
		target.GetActiveTrustedBuildBarrier() != nil || len(target.GetProtectedTargets()) != 1 {
		return false
	}
	inventory := target.GetProtectedTargets()[0]
	if inventory.GetKind() != "workloads" || inventory.GetTargetId() != request.TargetID {
		return false
	}
	_, digest, valid := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "workloads", TargetID: request.TargetID}})
	if !valid || target.GetProtectedTargetsDigest() != digest {
		return false
	}
	policy := target.GetTrustedBuildState()
	platforms := policy.GetRequiredPlatforms()
	if len(platforms) == 0 || slices.Contains(platforms, "") || !proto.Equal(policy, &ioriv1.TrustedBuildState{
		Mode: "base", AssignmentGeneration: 1, RequiredPlatforms: platforms, TransitionOpen: proto.Bool(false),
	}) {
		return false
	}
	identity := target.GetLiveWorkloadIdentity()
	expiry := identity.GetExpiresAt()
	if !jwsv1.ValidID(identity.GetClusterId()) || !ids.IsValid(identity.GetServiceAccountId(), "sva") ||
		!ids.IsValid(identity.GetClientId(), "soc") || !validNativeWorkloadAudience(identity.GetAudience()) ||
		expiry.CheckValid() != nil {
		return false
	}
	return validDatabaseTargetSnapshot(current) && time.Now().Before(expiry.AsTime())
}

func validDatabaseTargetSnapshot(current *ioriv1.SpecSnapshot) bool {
	components, fingerprints := current.GetSpec().GetComponents(), current.GetComponentFingerprints()
	if len(components) != 1 || len(fingerprints) != 1 {
		return false
	}
	component := components[0]
	if component.GetRoute() != nil || (component.GetKind() != "web" && component.GetKind() != "worker") {
		return false
	}
	normalized, err := spec.NormalizeV1(current.GetSpec(), current.GetNormalizationVersion())
	return err == nil && normalized.Digest == current.GetSpecDigest() && proto.Equal(normalized.Spec, current.GetSpec()) &&
		proto.Equal(fingerprints[0], &ioriv1.ComponentFingerprint{
			ComponentId: component.GetComponentId(), Fingerprint: normalized.ComponentFingerprints[component.GetComponentId()],
		})
}

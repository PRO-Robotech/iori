// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"crypto/tls"
	"net/http"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const JobTargetPath = "/v1/read-native-job-target"

// NativeJobTargetPeer pins the Job target route to the installed runtime. The
// database-off Kind installation already has the same proxy on the proof port.
func NativeJobTargetPeer(runtime, proof string) string {
	if runtime != "" {
		return runtime
	}
	if proof == "spiffe://iori-kind.local/ns/prt-iori/sa/iori-proxy-to-api" {
		return proof
	}
	return ""
}

func (h *projectionAuthorityHandler) serveJobTarget(ctx context.Context, w http.ResponseWriter, state *tls.ConnectionState, raw []byte) {
	h.serveInstalledNativeTarget(ctx, w, state, raw, h.nativeWorkloads.JobTargetID, h.nativeWorkloads.ReadJobTarget, decodeJobTarget)
}

// JobTargetClient reads one protected Jobs placement through the existing
// mTLS projection authority. It carries no controller bearer credentials.
type JobTargetClient struct {
	client  *ownerhttp.Client
	request databaseTargetRequest
}

func NewJobTargetClient(cfg ownerhttp.Config, installation, vaultProfileDigest, targetID string) (*JobTargetClient, error) {
	request := databaseTargetRequest{Version: projectionAuthorityVersion, InstallationID: installation,
		VaultProfileDigest: vaultProfileDigest, TargetID: targetID}
	if !request.validPins() {
		return nil, vaultkv.ErrInvalid
	}
	client, err := newProjectionAuthorityTransport(cfg, JobTargetPath, maxWorkloadTargetResponse)
	if err != nil {
		return nil, err
	}
	return &JobTargetClient{client: client, request: request}, nil
}

func (c *JobTargetClient) ReadJobTarget(ctx context.Context, address store.Address) (*ioriv1.ControllerTarget, error) {
	if c == nil {
		return nil, vaultkv.ErrUnavailable
	}
	return readInstalledNativeTarget(ctx, c.client, c.request, address, decodeJobTarget)
}

func decodeJobTarget(raw []byte, request databaseTargetRequest) *ioriv1.ControllerTarget {
	return decodeInstalledNativeTarget(raw, request, validJobTarget)
}

func validJobTarget(target *ioriv1.ControllerTarget, request databaseTargetRequest) bool {
	summary, current := target.GetTarget(), target.GetCurrent()
	address := summary.GetAddress()
	if request.Address.storeAddress() != (store.Address{AccountID: address.GetAccountId(), ProjectID: address.GetProjectId(),
		ApplicationID: address.GetApplicationId(), EnvironmentID: address.GetEnvironmentId()}) || summary.GetGeneration() != 1 ||
		summary.GetMode() != "active" || summary.GetRevision() <= 0 || current.GetRevision() != summary.GetRevision() ||
		target.GetPlanState() != "usable" || len(target.GetRouteRetirements()) != 0 || len(target.GetWorkloadRetirements()) != 0 ||
		target.GetMoreWorkloadRetirements() || len(target.GetProtectedTargets()) != 1 {
		return false
	}
	item := target.GetProtectedTargets()[0]
	if item.GetKind() != "jobs" || item.GetTargetId() != request.TargetID {
		return false
	}
	_, digest, ok := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "jobs", TargetID: request.TargetID}})
	if !ok || target.GetProtectedTargetsDigest() != digest {
		return false
	}
	components, fingerprints := current.GetSpec().GetComponents(), current.GetComponentFingerprints()
	if len(components) != 1 || len(fingerprints) != 1 || components[0].GetKind() != "job" || !jwsv1.ValidID(components[0].GetRunKey()) ||
		len(current.GetSpec().GetDatabaseRequests()) != 0 {
		return false
	}
	normalized, err := spec.NormalizeV1(current.GetSpec(), current.GetNormalizationVersion())
	component := components[0].GetComponentId()
	if err != nil || normalized.Digest != current.GetSpecDigest() || !proto.Equal(normalized.Spec, current.GetSpec()) ||
		!proto.Equal(fingerprints[0], &ioriv1.ComponentFingerprint{ComponentId: component, Fingerprint: normalized.ComponentFingerprints[component]}) {
		return false
	}
	identity := target.GetLiveWorkloadIdentity()
	expires := identity.GetExpiresAt()
	return jwsv1.ValidID(identity.GetClusterId()) && ids.IsValid(identity.GetServiceAccountId(), "sva") && ids.IsValid(identity.GetClientId(), "soc") &&
		validNativeWorkloadAudience(identity.GetAudience()) && expires != nil && expires.CheckValid() == nil && time.Now().Before(expires.AsTime())
}

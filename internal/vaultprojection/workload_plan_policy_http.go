// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// WorkloadPlanPolicyPath is reserved to installed workload plan and runtime ACL readers.
const WorkloadPlanPolicyPath = "/v1/read-workload-plan-policy"

// WorkloadPlanPolicyTimeout bounds the full proof, including discovery,
// independent rendering, live authority checks and both WAL reads. The
// individual backends retain their own shorter RPC deadlines.
const WorkloadPlanPolicyTimeout = 12 * time.Second

const (
	workloadPolicyWireVersion = 2
	maxWorkloadPolicyRequest  = 128 << 10
	maxWorkloadPolicyReply    = 1024
	maxWorkloadPolicyBindings = 32
)

type workloadPolicyRequest struct {
	Version        int                         `json:"version"`
	InstallationID string                      `json:"installationId"`
	AttemptID      string                      `json:"attemptId"`
	Plan           effectreadback.WorkloadPlan `json:"plan"`
}

type workloadPolicyReply struct {
	Version       int    `json:"version"`
	AttemptID     string `json:"attemptId"`
	RequestDigest string `json:"requestDigest"`
	Revision      int64  `json:"revision,string"`
	ACLDigest     string `json:"aclDigest"`
	ScopedDigest  string `json:"scopedDigest"`
}

func (p workloadPolicyRequest) valid(allowNativeJob bool) bool {
	plan := &p.Plan
	lookup := effectreadback.WorkloadProfileQuery{InstallationID: p.InstallationID,
		Scope: plan.Scope, Target: plan.Target, ComponentID: plan.ComponentID, ProfileID: plan.ProfileID}
	validPlacement := effectreadback.ValidateWorkloadPlanSelection(lookup) == nil
	if plan.Target.Kind == "jobs" {
		validPlacement = allowNativeJob && p.InstallationID == "iori-mvp" && plan.Target.TargetID == "native-jobs" &&
			plan.ClusterID == "iori-kind" && plan.Scope.AssignmentGeneration == 1 &&
			effectreadback.ValidateProtectedJobProfileSelection(lookup) == nil &&
			!slices.ContainsFunc(plan.Bindings, func(binding statusevidence.Binding) bool { return binding.Kind == "database" })
	}
	return p.Version == workloadPolicyWireVersion && jwsv1.ValidJTI(p.AttemptID) && validPlacement && plan.ProfileID != "" &&
		plan.DirectDelivery != nil && plan.DirectDelivery.FederationTokenAudience != "" && plan.VaultRole == "" && plan.VaultAuthMount == "" &&
		workloaddelivery.ValidConfigMapName(plan.DirectDelivery.ConfigMap) && workloaddelivery.ValidMaterialDigest(plan.DirectDelivery.MaterialDigest) &&
		workloaddelivery.ValidMaterialDigest(plan.LaunchPlanDigest) && workloaddelivery.ValidMaterialDigest(plan.ProfileDigest) &&
		(plan.ACLDigest == "" || workloaddelivery.ValidMaterialDigest(plan.ACLDigest)) &&
		plan.Bindings != nil && plan.Render != nil && len(plan.Bindings) == len(plan.Render) && len(plan.Bindings) <= maxWorkloadPolicyBindings
}

// NewWorkloadPlanPolicyHandler verifies only applied ACLs. The caller's
// certificate and a fresh challenge bind an uncommitted candidate to the reply.
func NewWorkloadPlanPolicyHandler(installation string, callers []string, timeout time.Duration,
	read func(context.Context, *effectreadback.WorkloadPlan) (WorkloadPlanPolicyEvidence, error),
) (http.Handler, error) {
	return newWorkloadPlanPolicyHandler(installation, callers, timeout, NativeJobPolicyPeer{}, nil, read)
}

type NativeJobPolicyPeer struct {
	URI        string
	SPKISHA256 [sha256.Size]byte
}

// NewInstalledWorkloadPlanPolicyHandler accepts native Job ACL requests from
// the controller and explicit sealed-plan readers on the projection proof endpoint.
func NewInstalledWorkloadPlanPolicyHandler(installation string, callers []string, timeout time.Duration,
	jobCaller string, jobPeerSPKI [sha256.Size]byte,
	read func(context.Context, *effectreadback.WorkloadPlan) (WorkloadPlanPolicyEvidence, error),
	readers ...NativeJobPolicyPeer,
) (http.Handler, error) {
	if installation != "iori-mvp" || !ownerhttp.ValidPeerURI(jobCaller) || !slices.Contains(callers, jobCaller) ||
		jobPeerSPKI == ([sha256.Size]byte{}) {
		return nil, ErrProjectionUnavailable
	}
	return newWorkloadPlanPolicyHandler(installation, callers, timeout, NativeJobPolicyPeer{URI: jobCaller, SPKISHA256: jobPeerSPKI}, readers, read)
}

func newWorkloadPlanPolicyHandler(installation string, callers []string, timeout time.Duration, jobWriter NativeJobPolicyPeer,
	jobReaders []NativeJobPolicyPeer,
	read func(context.Context, *effectreadback.WorkloadPlan) (WorkloadPlanPolicyEvidence, error),
) (http.Handler, error) {
	if !jwsv1.ValidID(installation) || len(callers) == 0 || timeout <= 0 || timeout > WorkloadPlanPolicyTimeout || read == nil {
		return nil, ErrProjectionUnavailable
	}
	for i, caller := range callers {
		if !ownerhttp.ValidPeerURI(caller) || slices.Contains(callers[:i], caller) {
			return nil, ErrProjectionUnavailable
		}
	}
	callers = slices.Clone(callers)
	for i, peer := range jobReaders {
		if !ownerhttp.ValidPeerURI(peer.URI) || !slices.Contains(callers, peer.URI) || peer.URI == jobWriter.URI ||
			peer.SPKISHA256 == ([sha256.Size]byte{}) || peer.SPKISHA256 == jobWriter.SPKISHA256 ||
			slices.ContainsFunc(jobReaders[:i], func(other NativeJobPolicyPeer) bool {
				return other.URI == peer.URI || other.SPKISHA256 == peer.SPKISHA256
			}) {
			return nil, ErrProjectionUnavailable
		}
	}
	jobReaders = slices.Clone(jobReaders)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.EscapedPath() != WorkloadPlanPolicyPath || r.URL.ForceQuery || r.URL.RawQuery != "" {
			http.NotFound(w, r)
			return
		}
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 ||
			len(r.TLS.PeerCertificates) == 0 || !slices.ContainsFunc(callers, func(caller string) bool { return ownerhttp.MatchesPeerURI(r.TLS.PeerCertificates[0], caller) }) ||
			len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("X-Vault-Token")) != 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 ||
			len(r.Header.Values("Content-Encoding")) != 0 {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		deadline, _ := ctx.Deadline()
		if limit := time.Now().Add(3 * time.Second); deadline.After(limit) {
			deadline = limit
		}
		if err := http.NewResponseController(w).SetReadDeadline(deadline); err != nil && !errors.Is(err, http.ErrNotSupported) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxWorkloadPolicyRequest))
		var oversized *http.MaxBytesError
		if errors.As(err, &oversized) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		var request workloadPolicyRequest
		if err != nil || !decodeWorkloadPolicyJSON(raw, &request) || !request.valid(jobWriter.URI != "") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		peer := r.TLS.PeerCertificates[0]
		if request.InstallationID != installation || (request.Plan.Target.Kind == "jobs" &&
			(!ownerhttp.PeerValidAt(*r.TLS, time.Now()) || !nativeJobPolicyPeerAllowed(peer, request.Plan.ACLDigest, jobWriter, jobReaders))) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		started := time.Now()
		evidence, err := read(ctx, &request.Plan)
		if err != nil || ctx.Err() != nil || !evidence.valid() || !evidence.matchesPlanSeal(request.Plan.ACLDigest) {
			slog.WarnContext(ctx, "workload plan policy proof failed", "reason", workloadProjectionFailureReason(err, ctx.Err()),
				"elapsed_ms", time.Since(started).Milliseconds())
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		body, err := json.Marshal(workloadPolicyReply{Version: request.Version, AttemptID: request.AttemptID,
			RequestDigest: workloadPolicyRequestDigest(raw), Revision: evidence.Applied.Number, ACLDigest: evidence.Applied.Digest,
			ScopedDigest: evidence.ScopedDigest})
		if err != nil || ctx.Err() != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}), nil
}

func nativeJobPolicyPeerAllowed(cert *x509.Certificate, sealedDigest string, writer NativeJobPolicyPeer, readers []NativeJobPolicyPeer) bool {
	digest := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	if digest == writer.SPKISHA256 && ownerhttp.MatchesPeerURI(cert, writer.URI) {
		return true
	}
	return sealedDigest != "" && slices.ContainsFunc(readers, func(reader NativeJobPolicyPeer) bool {
		return digest == reader.SPKISHA256 && ownerhttp.MatchesPeerURI(cert, reader.URI)
	})
}

type WorkloadPlanPolicyClient struct {
	installation string
	owner        *ownerhttp.Client
	nativeJobs   bool
}

func NewInstalledWorkloadPlanPolicyClient(transport ownerhttp.Config) (*WorkloadPlanPolicyClient, error) {
	client, err := NewWorkloadPlanPolicyClient(transport, "iori-mvp")
	if err != nil {
		return nil, err
	}
	client.nativeJobs = true
	return client, nil
}

func NewWorkloadPlanPolicyClient(transport ownerhttp.Config, installationID string) (*WorkloadPlanPolicyClient, error) {
	if !jwsv1.ValidID(installationID) || transport.Timeout <= 0 || transport.Timeout > WorkloadPlanPolicyTimeout {
		return nil, ErrProjectionUnavailable
	}
	transport.Path, transport.MinTLSVersion = WorkloadPlanPolicyPath, tls.VersionTLS13
	transport.RequestLimit, transport.ResponseLimit = maxWorkloadPolicyRequest, maxWorkloadPolicyReply
	client, err := ownerhttp.New(transport)
	if err != nil {
		return nil, err
	}
	return &WorkloadPlanPolicyClient{installation: installationID, owner: client}, nil
}

// ReadAppliedDigest returns the verified workload slot seal.
func (c *WorkloadPlanPolicyClient) ReadAppliedDigest(ctx context.Context, plan *effectreadback.WorkloadPlan) (string, error) {
	evidence, err := c.ReadAppliedEvidence(ctx, plan)
	return evidence.ScopedDigest, err
}

// ReadAppliedRevision returns the current WAL-confirmed application-wide OpenBao revision.
func (c *WorkloadPlanPolicyClient) ReadAppliedRevision(ctx context.Context, plan *effectreadback.WorkloadPlan) (Revision, error) {
	evidence, err := c.ReadAppliedEvidence(ctx, plan)
	return evidence.Applied, err
}

// ReadAppliedEvidence confirms the required slot ACL and returns the current
// application-wide revision from the same request.
func (c *WorkloadPlanPolicyClient) ReadAppliedEvidence(ctx context.Context, plan *effectreadback.WorkloadPlan) (WorkloadPlanPolicyEvidence, error) {
	if c == nil || c.owner == nil || plan == nil || ctx == nil || ctx.Err() != nil {
		return WorkloadPlanPolicyEvidence{}, ErrProjectionUnavailable
	}
	attempt, err := uuid.NewRandom()
	if err != nil {
		return WorkloadPlanPolicyEvidence{}, ErrProjectionUnavailable
	}
	request := workloadPolicyRequest{Version: workloadPolicyWireVersion,
		InstallationID: c.installation, AttemptID: attempt.String(), Plan: *plan}
	if !request.valid(c.nativeJobs) {
		return WorkloadPlanPolicyEvidence{}, ErrProjectionUnavailable
	}
	body, err := json.Marshal(request)
	if err != nil || len(body) > maxWorkloadPolicyRequest {
		return WorkloadPlanPolicyEvidence{}, ErrProjectionUnavailable
	}
	started := time.Now()
	raw, status, err := c.owner.PostStatus(ctx, body)
	var reply workloadPolicyReply
	if err != nil || status != http.StatusOK || ctx.Err() != nil || !decodeWorkloadPolicyJSON(raw, &reply) || reply.Version != request.Version ||
		reply.AttemptID != request.AttemptID || reply.RequestDigest != workloadPolicyRequestDigest(body) {
		slog.WarnContext(ctx, "workload plan policy exchange failed", "status", status, "elapsed_ms", time.Since(started).Milliseconds())
		return WorkloadPlanPolicyEvidence{}, ErrProjectionUnavailable
	}
	evidence := WorkloadPlanPolicyEvidence{
		Applied: Revision{Number: reply.Revision, Digest: reply.ACLDigest}, ScopedDigest: reply.ScopedDigest,
	}
	if !evidence.valid() || !evidence.matchesPlanSeal(request.Plan.ACLDigest) {
		return WorkloadPlanPolicyEvidence{}, ErrProjectionUnavailable
	}
	return evidence, nil
}

// The typed Go encoding preserves all int64 generations and revisions. Use
// that exact encoding on both sides of this private Iori-to-Iori transport.
func decodeWorkloadPolicyJSON(raw []byte, target any) bool {
	if json.Unmarshal(raw, target) != nil {
		return false
	}
	encoded, err := json.Marshal(target)
	return err == nil && bytes.Equal(raw, encoded)
}

func workloadPolicyRequestDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

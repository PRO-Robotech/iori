// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

// WorkloadProjectionPath is the independent ACL owner's read-only endpoint.
const WorkloadProjectionPath = "/v1/read-back-protected-workload-projection"

const (
	workloadProjectionVersion = 1
	workloadProjectionBudget  = 3 * time.Second
	workloadProjectionSkew    = 5 * time.Second
	workloadProjectionLimit   = 8 << 10
)

// WorkloadProjectionClientConfig pins the workload installation, cluster,
// Vault endpoint and the independent ACL owner's mTLS endpoint and identity.
// Owner.Timeout defaults to three seconds and must fit that budget.
type WorkloadProjectionClientConfig struct {
	InstallationID string
	ClusterID      string
	Vault          vaultkv.Endpoint
	Owner          ownerhttp.Config
	JobTargetID    string
}

// WorkloadProjectionClient reads the externally owned protected workload ACL.
// It sends no credentials beyond the configured mTLS identity. The owner must
// independently read the sealed expectation and current native projection.
//
// POST WorkloadProjectionPath uses RFC 8785 canonical JSON in both directions.
// The request contains version=1, a unique requestId, and query. The response
// echoes those exact fields and adds measuredAt, readAt (RFC 3339 strings), and
// result. A "confirmed" result includes expected and applied objects with string
// revision and digest fields. An authoritative "missing" result omits both objects.
// The query contains scope (workloaddelivery.Scope), vault (origin, jwtMount,
// kvMount, namespace, authMode), fenceTargetId, protectedTargetsDigest,
// fenceInventoryDigest, materialDigest, aclDigest, vaultAudience,
// serviceAccountId and clientId. A Job query also includes job and its
// domain-separated fence digest. Empty namespace or jwtMount remain explicit.
// Every other response is unavailable. The exchange carries private profile
// metadata and no workload assertions, bearer tokens, or secret values.
type WorkloadProjectionClient struct {
	installation string
	cluster      string
	jobTarget    string
	vault        vaultkv.Endpoint
	owner        *ownerhttp.Client
	timeout      time.Duration
}

var _ WorkloadProjectionReader = (*WorkloadProjectionClient)(nil)

func NewWorkloadProjectionClient(cfg WorkloadProjectionClientConfig) (*WorkloadProjectionClient, error) {
	if !jwsv1.ValidID(cfg.InstallationID) || !jwsv1.ValidID(cfg.ClusterID) || cfg.Vault.AuthMode != vaultkv.AuthProtectedOAuth ||
		cfg.Vault.Validate() != nil || cfg.Owner.Timeout < 0 || cfg.Owner.Timeout > workloadProjectionBudget ||
		(cfg.JobTargetID != "" && !jwsv1.ValidID(cfg.JobTargetID)) {
		return nil, ErrApprovalUnavailable
	}
	ownerOrigin, err := ioriclient.NormalizeOrigin(cfg.Owner.Origin)
	vaultOrigin, vaultErr := ioriclient.NormalizeOrigin(cfg.Vault.Origin)
	if err != nil || vaultErr != nil || ownerOrigin == vaultOrigin {
		return nil, ErrApprovalUnavailable
	}
	if cfg.Owner.Timeout == 0 {
		cfg.Owner.Timeout = workloadProjectionBudget
	}
	cfg.Owner.Path = WorkloadProjectionPath
	cfg.Owner.RequestLimit, cfg.Owner.ResponseLimit = workloadProjectionLimit, workloadProjectionLimit
	cfg.Owner.MinTLSVersion = tls.VersionTLS13
	owner, err := ownerhttp.New(cfg.Owner)
	if err != nil {
		return nil, ErrApprovalUnavailable
	}
	return &WorkloadProjectionClient{installation: cfg.InstallationID, cluster: cfg.ClusterID, jobTarget: cfg.JobTargetID, vault: cfg.Vault,
		owner: owner, timeout: cfg.Owner.Timeout}, nil
}

// ReadWorkloadProjection returns nil only on an explicitly missing ACL for
// this exact fresh challenge. A contradictory proof or failed dependency
// closes the read with ErrApprovalUnavailable.
func (c *WorkloadProjectionClient) ReadWorkloadProjection(ctx context.Context, query WorkloadProjectionQuery) (*WorkloadProjection, error) {
	if c == nil || c.owner == nil || ctx == nil || ctx.Err() != nil || !c.accepts(query) {
		return nil, ErrApprovalUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	id, err := uuid.NewRandom()
	if err != nil {
		return nil, ErrApprovalUnavailable
	}
	request := workloadProjectionRequest{Version: workloadProjectionVersion, RequestID: id.String(), Query: wireWorkloadProjectionQuery(query)}
	body, err := canonicalProjectionJSON(request)
	if err != nil {
		return nil, ErrApprovalUnavailable
	}
	started := time.Now()
	raw, err := c.owner.Post(ctx, body)
	completed := time.Now()
	if err != nil || ctx.Err() != nil {
		return nil, ErrApprovalUnavailable
	}
	projection, err := decodeWorkloadProjection(raw, request, query, started, completed)
	if ctx.Err() != nil {
		return nil, ErrApprovalUnavailable
	}
	return projection, err
}

func (c *WorkloadProjectionClient) accepts(query WorkloadProjectionQuery) bool {
	return acceptsWorkloadProjection(query, c.installation, c.cluster, c.jobTarget, c.vault)
}

func acceptsWorkloadProjection(query WorkloadProjectionQuery, installation, cluster, jobTarget string, vault vaultkv.Endpoint) bool {
	return query.Scope.Valid() && query.Scope.InstallationID == installation && query.Scope.ClusterID == cluster &&
		query.Vault == vault && query.Scope.VaultNamespace == vault.Namespace && jwsv1.ValidID(query.FenceTargetID) &&
		workloaddelivery.ValidMaterialDigest(query.ProtectedTargetsDigest) && workloaddelivery.ValidMaterialDigest(query.FenceInventoryDigest) &&
		workloaddelivery.ValidMaterialDigest(query.MaterialDigest) && workloaddelivery.ValidMaterialDigest(query.ACLDigest) &&
		workloaddelivery.ValidSubjectTokenAudience(query.VaultAudience) && jwsv1.ValidID(query.ServiceAccountID) &&
		jwsv1.ValidID(query.ClientID) && acceptsJobProjection(query, jobTarget)
}

func acceptsJobProjection(query WorkloadProjectionQuery, jobTarget string) bool {
	if jobTarget == "" {
		return query.Job == (workloadgrant.JobProvenance{})
	}
	digest, ok := jobProjectionFenceDigest(query)
	return ok && query.Job.TargetID == jobTarget && digest == query.FenceInventoryDigest
}

// WorkloadJobFenceDigest computes the protocol commitment to the exact Job
// coordinates in query.
func WorkloadJobFenceDigest(query WorkloadProjectionQuery) (string, bool) {
	return jobProjectionFenceDigest(query)
}

func jobProjectionFenceDigest(query WorkloadProjectionQuery) (string, bool) {
	job, scope := query.Job, query.Scope
	key := jobledger.Key{InstallationID: scope.InstallationID, ComponentID: scope.ComponentID, RunKey: job.RunKey,
		Address: store.Address{AccountID: scope.AccountID, ProjectID: scope.ProjectID,
			ApplicationID: scope.ApplicationID, EnvironmentID: scope.EnvironmentID}}
	if !scope.Valid() || !jwsv1.ValidID(job.OwnerID) || !jwsv1.ValidID(job.TargetID) || job.TargetID != query.FenceTargetID ||
		!jwsv1.ValidID(job.ControllerID) || !jwsv1.ValidID(job.RunKey) || !jwsv1.ValidJTI(job.UID) || job.Name != jobledger.JobName(key) ||
		!workloaddelivery.ValidMaterialDigest(query.ProtectedTargetsDigest) ||
		!workloaddelivery.ValidMaterialDigest(job.DefinitionDigest) || !workloaddelivery.ValidMaterialDigest(job.ChangeDigest) {
		return "", false
	}
	canonical, err := canonicalProjectionJSON(struct {
		Domain                 string                      `json:"domain"`
		Scope                  workloaddelivery.Scope      `json:"scope"`
		ProtectedTargetsDigest string                      `json:"protectedTargetsDigest"`
		Job                    workloadgrant.JobProvenance `json:"job"`
	}{"iori.protected-job-projection.v1", scope, query.ProtectedTargetsDigest, job})
	if err != nil {
		return "", false
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(canonical)), true
}

type workloadProjectionRequest struct {
	Version   int                         `json:"version"`
	RequestID string                      `json:"requestId"`
	Query     workloadProjectionQueryWire `json:"query"`
}

type workloadProjectionResponse struct {
	workloadProjectionRequest
	Result     string                       `json:"result"`
	MeasuredAt time.Time                    `json:"measuredAt"`
	ReadAt     time.Time                    `json:"readAt"`
	Expected   *workloadProjectionValueWire `json:"expected,omitempty"`
	Applied    *workloadProjectionValueWire `json:"applied,omitempty"`
}

type workloadProjectionQueryWire struct {
	Scope                  workloaddelivery.Scope      `json:"scope"`
	Vault                  workloadProjectionVault     `json:"vault"`
	FenceTargetID          string                      `json:"fenceTargetId"`
	ProtectedTargetsDigest string                      `json:"protectedTargetsDigest"`
	FenceInventoryDigest   string                      `json:"fenceInventoryDigest"`
	MaterialDigest         string                      `json:"materialDigest"`
	ACLDigest              string                      `json:"aclDigest"`
	VaultAudience          string                      `json:"vaultAudience"`
	ServiceAccountID       string                      `json:"serviceAccountId"`
	ClientID               string                      `json:"clientId"`
	Job                    workloadgrant.JobProvenance `json:"job,omitzero"`
}

type workloadProjectionVault struct {
	Origin    string           `json:"origin"`
	JWTMount  string           `json:"jwtMount"`
	KVMount   string           `json:"kvMount"`
	Namespace string           `json:"namespace"`
	AuthMode  vaultkv.AuthMode `json:"authMode"`
}

type workloadProjectionValueWire struct {
	Revision string `json:"revision"`
	Digest   string `json:"digest"`
}

func wireWorkloadProjectionQuery(query WorkloadProjectionQuery) workloadProjectionQueryWire {
	return workloadProjectionQueryWire{Scope: query.Scope, Vault: workloadProjectionVault(query.Vault), FenceTargetID: query.FenceTargetID,
		ProtectedTargetsDigest: query.ProtectedTargetsDigest, FenceInventoryDigest: query.FenceInventoryDigest,
		MaterialDigest: query.MaterialDigest, ACLDigest: query.ACLDigest, VaultAudience: query.VaultAudience,
		ServiceAccountID: query.ServiceAccountID, ClientID: query.ClientID, Job: query.Job}
}

func canonicalProjectionJSON(value any) ([]byte, error) {
	body, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return jcs.Transform(body)
}

func decodeWorkloadProjection(raw []byte, request workloadProjectionRequest, query WorkloadProjectionQuery,
	started, completed time.Time,
) (*WorkloadProjection, error) {
	var reply workloadProjectionResponse
	if len(raw) > workloadProjectionLimit || json.Unmarshal(raw, &reply) != nil || reply.workloadProjectionRequest != request ||
		reply.MeasuredAt.IsZero() || reply.MeasuredAt.Before(started.Add(-workloadProjectionSkew)) ||
		reply.ReadAt.Before(reply.MeasuredAt) || reply.ReadAt.After(completed.Add(workloadProjectionSkew)) {
		return nil, ErrApprovalUnavailable
	}
	// Round-trip equality admits only the closed canonical wire, including
	// exact member names and presence. Unknown, duplicate, or null members
	// cannot survive in the encoding of the typed value.
	canonical, err := canonicalProjectionJSON(reply)
	if err != nil || !bytes.Equal(canonical, raw) {
		return nil, ErrApprovalUnavailable
	}
	if reply.Result == "missing" && reply.Expected == nil && reply.Applied == nil {
		return nil, nil
	}
	if reply.Result != "confirmed" || reply.Expected == nil || reply.Applied == nil || *reply.Applied != *reply.Expected {
		return nil, ErrApprovalUnavailable
	}
	applied := vaultgrant.AppliedProjection(*reply.Applied)
	if !applied.Valid() {
		return nil, ErrApprovalUnavailable
	}
	return &WorkloadProjection{Query: query, Expected: applied, Applied: applied}, nil
}

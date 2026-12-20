// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package launchadmission enforces the volume and launch structure of the
// installed Iori/Vault Pod profiles. The installation independently authorizes
// Pod provenance, placement and Vault identity.
package launchadmission

import (
	"context"
	_ "crypto/sha256" // Register SHA-256 for distribution/reference.
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/distribution/reference"

	"github.com/PRO-Robotech/iori/internal/podshape"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	MutatePath    = "/mutate"
	ValidatePath  = "/validate"
	reviewVersion = "admission.k8s.io/v1"
	maxReviewSize = 3 << 20
	reviewTimeout = 5 * time.Second
)

// Config selects the managed namespaces, carrier image and approved launch profiles.
// An empty VaultAgentImage disables the stock Vault Injector profile.
type Config struct {
	Namespaces                []string
	CarrierImage              string
	VaultAgentImage           string
	DirectApprovals           []DirectApproval
	ResolveDirectDeployment   DirectDeploymentApprovalResolver
	AuthorizeDeploymentCreate func(ctx context.Context, username, uid string) error
	RegisterDeploymentPod     func(context.Context, DeploymentPodCandidate) error
	JobPodRegistrar           JobPodRegistrar
}

type handler struct {
	namespaces      map[string]struct{}
	accountScopes   bool
	carrierImage    string
	vaultAgentImage string
	directApprovals map[directProfileKey]map[directPlanKey]DirectApproval
	directWorkloads map[directWorkloadKey]struct{}
	deployments     DirectDeploymentApprovalResolver
	deploymentActor func(ctx context.Context, username, uid string) error
	deploymentPods  func(context.Context, DeploymentPodCandidate) error
	jobPods         JobPodRegistrar
	nativeJobs      *nativeJobPods
}

var namespaceName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// New constructs the external mutating and validating admission endpoints.
func New(cfg Config) (http.Handler, error) {
	if !pinnedImage(cfg.CarrierImage) {
		return nil, errors.New("carrier image must be a canonical sha256-pinned reference")
	}
	if (cfg.VaultAgentImage != "" || (len(cfg.DirectApprovals) == 0 && cfg.ResolveDirectDeployment == nil)) &&
		!pinnedImage(cfg.VaultAgentImage) {
		return nil, errors.New("Vault Agent image must be a canonical sha256-pinned reference")
	}
	if cfg.JobPodRegistrar != nil && cfg.VaultAgentImage != "" {
		return nil, errors.New("Job Pod registration requires a direct-only launch profile")
	}
	accountScopes := len(cfg.Namespaces) == 0 && cfg.ResolveDirectDeployment != nil &&
		len(cfg.DirectApprovals) == 0 && cfg.VaultAgentImage == "" && cfg.JobPodRegistrar == nil
	if accountScopes && cfg.AuthorizeDeploymentCreate == nil {
		return nil, errors.New("account-wide admission requires a verified Deployment Pod creator")
	}
	if cfg.RegisterDeploymentPod != nil && (cfg.ResolveDirectDeployment == nil || cfg.AuthorizeDeploymentCreate == nil) {
		return nil, errors.New("Deployment Pod registration requires an approved launch and verified creator")
	}
	if len(cfg.Namespaces) == 0 && !accountScopes {
		return nil, errors.New("at least one managed namespace is required")
	}
	namespaces := make(map[string]struct{}, len(cfg.Namespaces))
	for _, namespace := range cfg.Namespaces {
		if !namespaceName.MatchString(namespace) {
			return nil, errors.New("invalid managed namespace")
		}
		namespaces[namespace] = struct{}{}
	}
	h := &handler{
		namespaces: namespaces, accountScopes: accountScopes, carrierImage: cfg.CarrierImage, vaultAgentImage: cfg.VaultAgentImage,
		directApprovals: make(map[directProfileKey]map[directPlanKey]DirectApproval),
		directWorkloads: make(map[directWorkloadKey]struct{}),
		deployments:     cfg.ResolveDirectDeployment, deploymentActor: cfg.AuthorizeDeploymentCreate, jobPods: cfg.JobPodRegistrar,
		deploymentPods: cfg.RegisterDeploymentPod,
	}
	for _, approval := range cfg.DirectApprovals {
		if h.jobPods != nil && approval.Job != nil && approval.Job.CreatorUID == "" {
			return nil, errors.New("Job Pod registration requires the installed creator UID")
		}
		if err := h.addDirectApproval(approval); err != nil {
			return nil, err
		}
	}
	return h, nil
}

func pinnedImage(image string) bool {
	if image != strings.ToLower(image) {
		return false
	}
	ref, err := reference.ParseNormalizedNamed(image)
	if err != nil || ref.String() != image {
		return false
	}
	digested, ok := ref.(reference.Digested)
	if !ok || digested.Digest().Algorithm() != "sha256" {
		return false
	}
	_, tagged := ref.(reference.Tagged)
	return !tagged
}

// CheckFinalPod verifies the legacy injected shape used by validating admission.
// The caller independently verifies the Pod's identity and approved plan.
func CheckFinalPod(raw []byte, namespace, carrierImage, vaultAgentImage string) error {
	return CheckFinalPodWithDirectApproval(raw, namespace, carrierImage, vaultAgentImage, nil)
}

// CheckFinalPodWithDirectApproval verifies the same final shape as validating
// admission. A nil approval selects the legacy profile. The caller verifies
// the creator of an admitted Job Pod using its authenticated CREATE audit.
func CheckFinalPodWithDirectApproval(raw []byte, namespace, carrierImage, vaultAgentImage string, approval *DirectApproval) error {
	if !namespaceName.MatchString(namespace) || !pinnedImage(carrierImage) || len(raw) > maxReviewSize {
		return errors.New("invalid installed launch profile")
	}
	p, valid := decodePod(raw, namespace)
	if !valid {
		return errors.New("invalid admitted Pod")
	}
	if approval != nil {
		if !approval.valid() {
			return errors.New("invalid installed direct workload approval")
		}
		_, err := p.checkDirect(carrierImage, *approval, false)
		return err
	}
	if p.requestsDirect() || !pinnedImage(vaultAgentImage) {
		return errors.New("installed launch profile does not allow this delivery mode")
	}
	_, err := p.check(carrierImage, vaultAgentImage, false)
	return err
}

type groupVersionKind struct {
	Group   string `json:"group"`
	Version string `json:"version"`
	Kind    string `json:"kind"`
}

type groupVersionResource struct {
	Group    string `json:"group"`
	Version  string `json:"version"`
	Resource string `json:"resource"`
}

type request struct {
	UID         string                `json:"uid"`
	Name        string                `json:"name"`
	Kind        groupVersionKind      `json:"kind"`
	Resource    groupVersionResource  `json:"resource"`
	SubResource string                `json:"subResource"`
	Operation   string                `json:"operation"`
	Namespace   string                `json:"namespace"`
	RequestKind *groupVersionKind     `json:"requestKind"`
	RequestRes  *groupVersionResource `json:"requestResource"`
	RequestSub  string                `json:"requestSubResource"`
	User        podCreator            `json:"userInfo,omitzero"`
	DryRun      bool                  `json:"dryRun"`
	Object      json.RawMessage       `json:"object"`
	OldObject   json.RawMessage       `json:"oldObject"`
}

func (r request) podOperation(mutate bool) bool {
	kind := groupVersionKind{Version: "v1", Kind: "Pod"}
	resource := groupVersionResource{Version: "v1", Resource: "pods"}
	if r.Kind != kind || r.Resource != resource ||
		(r.RequestKind != nil && *r.RequestKind != kind) ||
		(r.RequestRes != nil && *r.RequestRes != resource) ||
		(r.RequestSub != "" && r.RequestSub != r.SubResource) {
		return false
	}
	switch r.Operation {
	case "CREATE":
		return r.SubResource == "" && (len(r.OldObject) == 0 || string(r.OldObject) == "null")
	case "UPDATE":
		return !mutate && (r.SubResource == "" || r.SubResource == "ephemeralcontainers")
	default:
		return false
	}
}

type review struct {
	APIVersion string    `json:"apiVersion"`
	Kind       string    `json:"kind"`
	Request    *request  `json:"request,omitempty"`
	Response   *response `json:"response,omitempty"`
}

type response struct {
	UID              string            `json:"uid"`
	Allowed          bool              `json:"allowed"`
	Status           *status           `json:"status,omitempty"`
	PatchType        string            `json:"patchType,omitempty"`
	Patch            []byte            `json:"patch,omitempty"`
	AuditAnnotations map[string]string `json:"auditAnnotations,omitempty"`
}

type status struct {
	Code    int    `json:"code"`
	Reason  string `json:"reason"`
	Message string `json:"message"`
}

type patchOperation struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value,omitempty"`
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	mutatePath, validatePath := MutatePath, ValidatePath
	if h.nativeJobs != nil {
		mutatePath, validatePath = NativeJobMutatePath, NativeJobValidatePath
	}
	mutate := r.URL.EscapedPath() == mutatePath
	if !mutate && r.URL.EscapedPath() != validatePath {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "POST is required", http.StatusMethodNotAllowed)
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		http.Error(w, "application/json is required", http.StatusUnsupportedMediaType)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), reviewTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	_ = http.NewResponseController(w).SetReadDeadline(deadline)
	if ctx.Err() != nil {
		http.Error(w, "admission request expired", http.StatusRequestTimeout)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxReviewSize))
	if ctx.Err() != nil {
		http.Error(w, "admission request expired", http.StatusRequestTimeout)
		return
	}
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		http.Error(w, "admission review is too large", http.StatusRequestEntityTooLarge)
		return
	}
	var input review
	if err != nil || json.Unmarshal(body, &input) != nil || input.APIVersion != reviewVersion ||
		input.Kind != "AdmissionReview" || input.Response != nil || input.Request == nil ||
		strings.TrimSpace(input.Request.UID) != input.Request.UID || input.Request.UID == "" {
		http.Error(w, "invalid admission review", http.StatusBadRequest)
		return
	}

	out := h.evaluate(ctx, *input.Request, mutate)
	if ctx.Err() != nil {
		http.Error(w, "admission request expired", http.StatusRequestTimeout)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(review{APIVersion: reviewVersion, Kind: "AdmissionReview", Response: &out})
}

func (h *handler) evaluate(ctx context.Context, req request, mutate bool) response {
	out := response{UID: req.UID}
	if !req.podOperation(mutate) {
		out.Status = &status{Code: http.StatusBadRequest, Reason: "BadRequest", Message: "unsupported admission operation"}
		return out
	}
	if _, ok := h.namespaces[req.Namespace]; !ok && !(h.accountScopes && ids.IsValid(req.Namespace, "acc")) {
		out.Status = denied("namespace is outside the managed profile")
		return out
	}
	p, valid := decodePod(req.Object, req.Namespace)
	var old pod
	if req.Operation == "UPDATE" {
		var oldValid bool
		old, oldValid = decodePod(req.OldObject, req.Namespace)
		valid = valid && oldValid
	}
	if !valid {
		out.Status = &status{Code: http.StatusBadRequest, Reason: "BadRequest", Message: "invalid Pod in admission review"}
		return out
	}
	network, networkLabeled := p.Metadata.Labels[workloaddelivery.DatabaseNetworkLabel]
	previousNetwork, previousLabeled := old.Metadata.Labels[workloaddelivery.DatabaseNetworkLabel]
	if (networkLabeled || previousLabeled) && (!p.requestsDirect() || h.deployments == nil ||
		req.Operation == "UPDATE" && (network != previousNetwork || networkLabeled != previousLabeled)) {
		out.Status = denied("database network access requires the approved and immutable Deployment label")
		return out
	}
	if req.Operation == "UPDATE" && (p.requestsDirect() || old.requestsDirect()) && !p.sameDirectProfile(old) {
		out.Status = denied("direct workload delivery profile is immutable")
		return out
	}
	if req.Operation == "CREATE" && p.requestsDirect() && p.Spec.NodeName != "" {
		out.Status = denied("direct workload Pod must be unbound at creation")
		return out
	}
	var patch []patchOperation
	var approval *DirectApproval
	var err error
	if h.nativeJobs != nil {
		patch, approval, err = h.checkNativeJobPod(ctx, req, p, old, mutate)
	} else {
		patch, err = h.checkPod(ctx, p, old, req, mutate)
	}
	if err != nil {
		out.Status = denied(err.Error())
		return out
	}
	if len(patch) != 0 {
		out.Patch, err = json.Marshal(patch)
		if err != nil {
			out.Status = &status{Code: http.StatusInternalServerError, Reason: "InternalError", Message: "could not encode Pod patch"}
			return out
		}
		out.PatchType = "JSONPatch"
	}
	if !mutate && req.Operation == "CREATE" && !req.DryRun {
		// This webhook only attests its structural validation. The external
		// authority binds the shape to placement and profile before using it.
		digest, err := podshape.FinalCreate(req.Object)
		if err != nil && p.requestsDirect() {
			out.Status = denied("could not attest the final direct workload Pod")
			return out
		}
		if err == nil {
			if rejected := h.registerDeploymentPod(ctx, req, p, digest); rejected != nil {
				out.Status = rejected
				return out
			}
			if rejected := h.registerJobPod(ctx, req, p, digest, approval); rejected != nil {
				out.Status = rejected
				return out
			}
			out.AuditAnnotations = map[string]string{
				podshape.AuditAnnotationKey:                       digest,
				podshape.AuditAnnotationKeyForPod(p.Metadata.UID): digest,
			}
		}
	}
	out.Allowed = true
	return out
}

func decodePod(raw json.RawMessage, namespace string) (pod, bool) {
	var p pod
	ok := json.Unmarshal(raw, &p) == nil && p.APIVersion == "v1" &&
		p.Kind == "Pod" && p.Metadata.Namespace == namespace
	return p, ok
}

func denied(message string) *status {
	return &status{Code: http.StatusForbidden, Reason: "Forbidden", Message: message}
}

func normalizeMounts(carrierIndex, carrierVaultIndex, appVaultIndex int, appVault volumeMount) []patchOperation {
	var patch []patchOperation
	if carrierVaultIndex >= 0 {
		patch = append(patch, patchOperation{
			Op:   "remove",
			Path: fmt.Sprintf("/spec/initContainers/%d/volumeMounts/%d", carrierIndex, carrierVaultIndex),
		})
	}
	if !isTrue(appVault.ReadOnly) {
		op := "add"
		if appVault.ReadOnly != nil {
			op = "replace"
		}
		readOnly := true
		patch = append(patch, patchOperation{
			Op:    op,
			Path:  fmt.Sprintf("/spec/containers/0/volumeMounts/%d/readOnly", appVaultIndex),
			Value: &readOnly,
		})
	}
	return patch
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package dbordereffect is the external database owner's native CREATE adapter.
package dbordereffect

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"regexp"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	AdmissionPath = "/validate-cnpg-create"
	// AuditAnnotationKey records the exact committed dispatch fingerprint.
	AuditAnnotationKey = "iori-db-create-consumption-v1"
	reviewVersion      = "admission.k8s.io/v1"
	reviewTimeout      = 5 * time.Second
	maxReviewSize      = 1 << 20
	maxProofSize       = 64 << 10
)

var (
	dnsLabel  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	principal = regexp.MustCompile(`^[!-~]{1,253}$`)
)

// WriterIdentity is the original Kubernetes-authenticated request user.
// The UID must accompany the username, even for a ServiceAccount.
type WriterIdentity struct {
	Username string `json:"username"`
	UID      string `json:"uid"`
}

// NamespaceTarget is enrolled for the lifetime of one infrastructure namespace.
type NamespaceTarget struct {
	Scope        dborderowner.Scope
	ClusterID    string
	Namespace    string
	NamespaceUID string
}

// CreateTarget identifies a literal CNPG CREATE endpoint in that namespace.
type CreateTarget struct {
	NamespaceTarget
	Kind     string
	Resource string
	Name     string
}

// CreatePlan contains the trusted, frozen coordinates for one native operation.
// The plan source derives these fingerprints from installed configuration and
// the accepted order independently of the incoming AdmissionReview object.
type CreatePlan struct {
	Order              dborderowner.EffectOrder
	Operation          dborderowner.EffectOperation
	Writer             WriterIdentity
	TargetDigest       string
	PlanDigest         string
	ProviderPlanDigest string
}

func (p CreatePlan) intent() dborderowner.EffectIntent {
	return dborderowner.EffectIntent{Order: p.Order, Operation: p.Operation, ProviderPlanDigest: p.ProviderPlanDigest,
		TargetDigest: p.TargetDigest, PlanDigest: p.PlanDigest, Principal: p.Writer.Username, PrincipalUID: p.Writer.UID}
}

// CreateClaim carries the complete native context to the installed signer and
// journal. Request.RequestID is the AdmissionReview UID. CNPGAttemptID comes
// from CreateOptions and must match the writer's reserved native dispatch.
type CreateClaim struct {
	Target  CreateTarget
	Request dborderowner.EffectRequest
}

type SignedCreatePermit struct {
	Permit dborderowner.EffectPermit
	Proof  []byte
}

type VerifyNamespace func(context.Context, NamespaceTarget) error
type ResolveCreatePlan func(context.Context, CreateTarget, WriterIdentity) (CreatePlan, error)

// SignCreatePermit must limit the signed expiry to the passed context deadline
// when the admission handler uses a process-local writer dispatch.
type SignCreatePermit func(context.Context, CreateClaim) (SignedCreatePermit, error)
type ConsumeCreatePermit func(context.Context, CreateClaim, SignedCreatePermit) (dborderowner.EffectDispatch, error)

// Config belongs to one external owner. BindCNPGServerOnlyAdmission pairs a
// server-TLS listener with the local writer. Independent listeners must
// require the installed API server's client certificate and pin its URI and
// key. VerifyNamespace checks the live UID, Active phase and absence of
// deletion. ResolvePlan is read-only. Consume verifies the signed claim and
// exact writer reservation and returns a WAL-confirmed dispatch.
type Config struct {
	Namespace       NamespaceTarget
	Writer          WriterIdentity
	APIServerURI    string
	APIServerSPKI   [sha256.Size]byte
	VerifyNamespace VerifyNamespace
	ResolvePlan     ResolveCreatePlan
	SignPermit      SignCreatePermit
	Consume         ConsumeCreatePermit
	dispatches      *cnpgCreateDispatches
}

type handler struct {
	cfg    Config
	closed bool
}

// New constructs a fail-closed validating AdmissionReview v1 handler. Its
// webhook configuration requires sideEffects NoneOnDryRun and failurePolicy Fail.
func New(cfg Config) (http.Handler, error) {
	a := cfg.Namespace.Scope.Address
	if !jwsv1.ValidID(cfg.Namespace.Scope.InstallationID) || !jwsv1.ValidID(a.AccountID) || !jwsv1.ValidID(a.ProjectID) ||
		!jwsv1.ValidApplicationID(a.ApplicationID) || !jwsv1.ValidEnvironmentID(a.EnvironmentID) ||
		!jwsv1.ValidID(cfg.Namespace.ClusterID) || !dnsLabel.MatchString(cfg.Namespace.Namespace) || !jwsv1.ValidJTI(cfg.Namespace.NamespaceUID) ||
		!principal.MatchString(cfg.Writer.Username) || !jwsv1.ValidJTI(cfg.Writer.UID) ||
		(cfg.dispatches == nil && (!ownerhttp.ValidPeerURI(cfg.APIServerURI) || cfg.APIServerSPKI == ([sha256.Size]byte{}))) ||
		cfg.VerifyNamespace == nil || cfg.ResolvePlan == nil || cfg.SignPermit == nil || cfg.Consume == nil {
		return nil, errors.New("invalid CNPG CREATE admission installation")
	}
	return &handler{cfg: cfg}, nil
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !ownerhttp.MatchesKubernetesWebhookURL(r.URL, AdmissionPath) {
		http.NotFound(w, r)
		return
	}
	if !h.validTransport(r.TLS) {
		http.Error(w, "unverified API server", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "POST is required", http.StatusMethodNotAllowed)
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Encoding") != "" {
		http.Error(w, "application/json is required", http.StatusUnsupportedMediaType)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), reviewTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	_ = http.NewResponseController(w).SetReadDeadline(deadline)
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxReviewSize))
	defer clear(body)
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		http.Error(w, "admission review is too large", http.StatusRequestEntityTooLarge)
		return
	}
	if ctx.Err() != nil {
		http.Error(w, "admission request expired", http.StatusRequestTimeout)
		return
	}
	uid, request, ok := decodeReview(body)
	if err != nil || !ok {
		http.Error(w, "invalid admission review", http.StatusBadRequest)
		return
	}
	result := h.evaluate(ctx, uid, request)
	if ctx.Err() != nil || !h.validTransport(r.TLS) {
		result = rejected(uid, http.StatusServiceUnavailable, "ServiceUnavailable", "admission attempt unavailable")
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(reviewResponse{APIVersion: reviewVersion, Kind: "AdmissionReview", Response: result})
}

func (h *handler) validTransport(state *tls.ConnectionState) bool {
	if state == nil || state.Version < tls.VersionTLS12 || !state.HandshakeComplete {
		return false
	}
	if h.closed || h.cfg.dispatches != nil {
		return true
	}
	if !ownerhttp.PeerValidAt(*state, time.Now()) {
		return false
	}
	leaf := state.PeerCertificates[0]
	return ownerhttp.MatchesPeerURI(leaf, h.cfg.APIServerURI) && sha256.Sum256(leaf.RawSubjectPublicKeyInfo) == h.cfg.APIServerSPKI
}

func (h *handler) evaluate(ctx context.Context, uid string, request map[string]any) admissionResponse {
	target, writer, dryRun, attemptID, object, ok := nativeCreate(h.cfg.Namespace, request)
	if !ok {
		return rejected(uid, http.StatusBadRequest, "BadRequest", "invalid CNPG CREATE")
	}
	if writer != h.cfg.Writer {
		return rejected(uid, http.StatusForbidden, "Forbidden", "unapproved CNPG writer")
	}
	body, ok := bodyDigest(target, object)
	if !ok {
		return rejected(uid, http.StatusBadRequest, "BadRequest", "invalid CNPG CREATE object")
	}
	// A server-only dispatch exists only for the writer's one-shot POST.
	// The writer guard's negative dry-run must observe the same denial at startup.
	if h.closed || (dryRun && h.cfg.dispatches != nil) {
		return evidenceFailure(uid, dborderowner.ErrDenied)
	}
	var dispatch *cnpgCreateDispatch
	if gate := h.cfg.dispatches; gate != nil {
		user, _ := request["userInfo"].(map[string]any)
		dispatch = gate.match(target, body, attemptID, user)
		if dispatch == nil {
			return evidenceFailure(uid, dborderowner.ErrDenied)
		}
		bounded, cancel := context.WithDeadline(ctx, dispatch.deadline)
		defer cancel()
		stop := context.AfterFunc(dispatch.ctx, cancel)
		defer stop()
		ctx = bounded
		if ctx.Err() != nil || !dispatch.live() {
			return evidenceFailure(uid, dborderowner.ErrUnavailable)
		}
	}
	if err := h.cfg.VerifyNamespace(ctx, target.NamespaceTarget); err != nil || ctx.Err() != nil {
		return evidenceFailure(uid, err)
	}
	plan, err := h.cfg.ResolvePlan(ctx, target, writer)
	if err != nil || ctx.Err() != nil {
		return evidenceFailure(uid, err)
	}
	if !matchesPlan(target, writer, body, plan) {
		return rejected(uid, http.StatusForbidden, "Forbidden", "CNPG CREATE differs from approved plan")
	}
	if dryRun {
		return admissionResponse{UID: uid, Allowed: true}
	}
	claim := CreateClaim{Target: target,
		Request: dborderowner.EffectRequest{RequestID: uid, CNPGAttemptID: attemptID, Intent: plan.intent()}}
	if dispatch != nil && !h.cfg.dispatches.claim(ctx, dispatch, claim.Request) {
		return evidenceFailure(uid, dborderowner.ErrDenied)
	}
	signed, err := h.cfg.SignPermit(ctx, claim)
	if err != nil || ctx.Err() != nil || (dispatch != nil && !dispatch.live()) {
		return evidenceFailure(uid, err)
	}
	permit := signed.Permit
	deadline, _ := ctx.Deadline()
	if permit.RequestID != uid || permit.CNPGAttemptID != attemptID || permit.Intent != claim.Request.Intent ||
		!jwsv1.ValidJTI(permit.ID) || !time.Now().Before(permit.ExpiresAt) ||
		(dispatch != nil && permit.ExpiresAt.After(deadline)) ||
		!permit.ExpiresAt.Equal(permit.ExpiresAt.Truncate(time.Microsecond)) || len(signed.Proof) == 0 || len(signed.Proof) > maxProofSize {
		return evidenceFailure(uid, nil)
	}
	signed.Proof = bytes.Clone(signed.Proof)
	defer clear(signed.Proof)
	proofDigest := fmt.Sprintf("sha256:%x", sha256.Sum256(signed.Proof))
	committed, err := h.cfg.Consume(ctx, claim, signed)
	if err != nil || ctx.Err() != nil || (dispatch != nil && !dispatch.live()) {
		return evidenceFailure(uid, err)
	}
	if !sameDispatch(committed, permit, uid, proofDigest) {
		return evidenceFailure(uid, nil)
	}
	audit, err := ConsumptionAuditValue(claim, committed)
	if err != nil {
		return evidenceFailure(uid, err)
	}
	return admissionResponse{UID: uid, Allowed: true, AuditAnnotations: map[string]string{
		AuditAnnotationKey: audit, AuditAnnotationKeyForRequest(uid): audit,
	}}
}

func matchesPlan(target CreateTarget, writer WriterIdentity, body string, plan CreatePlan) bool {
	return plan.Order.Key.Scope == target.Scope && dnsLabel.MatchString(plan.Order.Key.RequestID) &&
		jwsv1.ValidJTI(plan.Order.AttemptID) && jwsv1.ValidJTI(plan.Order.DecisionID) &&
		plan.Writer == writer && allowsOperation(target.Kind, plan.Operation) &&
		plan.TargetDigest == TargetDigest(target, plan.Operation) && plan.PlanDigest == body &&
		workloaddelivery.ValidMaterialDigest(plan.ProviderPlanDigest)
}

func sameDispatch(dispatch dborderowner.EffectDispatch, permit dborderowner.EffectPermit, uid, proofDigest string) bool {
	return permit.RequestID == uid && dispatch.Permit.RequestID == uid && dispatch.Permit.ID == permit.ID &&
		dispatch.Permit.CNPGAttemptID == permit.CNPGAttemptID &&
		dispatch.Permit.Intent == permit.Intent && dispatch.Permit.ExpiresAt.Equal(permit.ExpiresAt) &&
		dispatch.RequestID == uid && dispatch.ProofDigest == proofDigest && !dispatch.ConsumedAt.IsZero() &&
		dispatch.ConsumedAt.Before(permit.ExpiresAt) && time.Now().Before(permit.ExpiresAt)
}

func evidenceFailure(uid string, err error) admissionResponse {
	if errors.Is(err, dborderowner.ErrDenied) || errors.Is(err, dborderowner.ErrNotFound) || errors.Is(err, dborderowner.ErrConflict) {
		return rejected(uid, http.StatusForbidden, "Forbidden", "CNPG CREATE was not authorized")
	}
	return rejected(uid, http.StatusServiceUnavailable, "ServiceUnavailable", "CNPG CREATE authorization unavailable")
}

func rejected(uid string, code int, reason, message string) admissionResponse {
	return admissionResponse{UID: uid, Status: &responseStatus{Code: code, Reason: reason, Message: message}}
}

type reviewResponse struct {
	APIVersion string            `json:"apiVersion"`
	Kind       string            `json:"kind"`
	Response   admissionResponse `json:"response"`
}

type admissionResponse struct {
	UID              string            `json:"uid"`
	Allowed          bool              `json:"allowed"`
	Status           *responseStatus   `json:"status,omitempty"`
	AuditAnnotations map[string]string `json:"auditAnnotations,omitempty"`
}

type responseStatus struct {
	Code    int    `json:"code"`
	Reason  string `json:"reason"`
	Message string `json:"message"`
}

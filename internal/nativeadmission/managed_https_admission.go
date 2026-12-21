// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package nativeadmission

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

const (
	ManagedHTTPSCreatePath        = "/validate/managed-https-create"
	ManagedHTTPSCreateWebhookName = "managed-https-create.iori.pro-robotech.io"
	managedHTTPSWitnessAnnotation = "create-witness"
	managedHTTPSRefusalAnnotation = "create-refusal"
	managedHTTPSDispatchWindow    = 30 * time.Second
)

// ManagedHTTPSAdmissionConfig pins the owner and projected writer's lifetime.
// Supply the projected credential provider and wire WriterCredentials as the
// writer's Kubernetes credential callback. BeginCreate and BeginUpdate freeze
// the dispatch identity and the webhook checks the authenticated token's JTI.
// Both resolvers must freshly authorize the installation, assignment
// version, account, project, app, environment and component in the attempt.
// Wire CheckWorkload to ManagedHTTPSObserver.VerifyCreateWorkload on the same
// pinned cluster. When supplied, ReadAudit reads the unique terminal event
// from that cluster's protected RequestResponse audit stream and is required
// evidence for recovering lost replies.
type ManagedHTTPSAdmissionConfig struct {
	ClusterID, InstallationID, StateDirectory string
	// OpenJournal supplies a fresh, trusted descriptor for StateDirectory.
	// Admission closes each descriptor after the operation.
	OpenJournal             func(string) (*os.File, error)
	Writer                  kubeobserve.PreparedWorkloadCreateActor
	WriterCredential        kubeobserve.CredentialProvider
	ResolveAuthorizedRoute  func(context.Context, kubeobserve.ManagedHTTPSCreateAttempt) (*kubeobserve.ManagedHTTPSRoute, error)
	ResolveAuthorizedUpdate func(context.Context, kubeobserve.ManagedHTTPSUpdateAttempt) (*kubeobserve.ManagedHTTPSRoute, error)
	CheckWorkload           func(context.Context, *kubeobserve.ManagedHTTPSRoute) error
	ReadAudit               func(context.Context, string, string, string) ([]byte, error)
}

// ManagedHTTPSAdmission is owned by the same installation controller as the
// writer. Its preparation callbacks are private to that writer. Store the
// evidence alongside the persistent CREATE receipts and keep both across
// controller restarts. Matching CREATE and UPDATE requests pass this webhook.
type ManagedHTTPSAdmission struct {
	config      ManagedHTTPSAdmissionConfig
	now         func() time.Time
	mu          sync.Mutex
	active      map[managedHTTPSAdmissionKey]*managedHTTPSAdmissionLease
	updates     map[managedHTTPSAdmissionKey]*managedHTTPSUpdateLease
	credentials map[context.Context]kubeobserve.PreparedWorkloadCreateActor
}

type managedHTTPSAdmissionKey struct{ kind, namespace, name string }

type managedHTTPSAdmissionLease struct {
	armed managedHTTPSCreateArming
	ctx   context.Context
}

// NewManagedHTTPSAdmission constructs a validating AdmissionReview handler.
// Expose it only on the installation's protected kube-apiserver endpoint. Use
// admission.k8s.io/v1, Exact, Fail and NoneOnDryRun for the installed writer's
// CREATE rules. Keep tenant principals out of route-writing RBAC and prevent
// parent Namespace name reuse while admitted requests can reach storage.
func NewManagedHTTPSAdmission(config ManagedHTTPSAdmissionConfig) (*ManagedHTTPSAdmission, error) {
	path := config.StateDirectory
	if !jwsv1.ValidID(config.ClusterID) || !jwsv1.ValidID(config.InstallationID) ||
		!filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" || len(path) > 3950 ||
		!validManagedHTTPSWriter(config.Writer) || config.WriterCredential == nil ||
		config.ResolveAuthorizedRoute == nil || config.CheckWorkload == nil {
		return nil, kubeobserve.ErrInvalidConfig
	}
	dir, err := config.openReceiptDirectory()
	if err != nil {
		return nil, kubeobserve.ErrManagedHTTPSReceipt
	}
	_ = dir.Close()
	return &ManagedHTTPSAdmission{config: config, now: time.Now,
		active:      make(map[managedHTTPSAdmissionKey]*managedHTTPSAdmissionLease),
		updates:     make(map[managedHTTPSAdmissionKey]*managedHTTPSUpdateLease),
		credentials: make(map[context.Context]kubeobserve.PreparedWorkloadCreateActor),
	}, nil
}

func (config ManagedHTTPSAdmissionConfig) openReceiptDirectory() (*os.File, error) {
	if config.OpenJournal == nil {
		return trustedfile.OpenDirectory(config.StateDirectory)
	}
	dir, err := trustedfile.OpenPrivateDirectory(config.StateDirectory, config.OpenJournal)
	if err != nil {
		return nil, kubeobserve.ErrManagedHTTPSReceipt
	}
	return dir, nil
}

func validManagedHTTPSWriter(actor kubeobserve.PreparedWorkloadCreateActor) bool {
	const prefix = "system:serviceaccount:"
	const maxUsername = len(prefix) + 63 + 1 + 253
	if actor.Username != prefix+actor.Namespace+":"+actor.ServiceAccount || len(actor.Username) > maxUsername ||
		!nativeWriter.MatchString(actor.Username) || !jwsv1.ValidID(actor.UID) || !jwsv1.ValidJTI(actor.PodUID) ||
		len(actor.PodName) > 253 || !nativeWriter.MatchString(prefix+actor.Namespace+":"+actor.PodName) {
		return false
	}
	credential, scoped := strings.CutPrefix(actor.CredentialID, "JTI=")
	return actor.CredentialID == "" || (scoped && jwsv1.ValidJTI(credential))
}

// BeginCreate binds the exact single writer dispatch. Finishing withdraws
// the active lease. The durable arming and any admission decision remain.
func (h *ManagedHTTPSAdmission) BeginCreate(ctx context.Context, attempt kubeobserve.ManagedHTTPSCreateAttempt) (func(), error) {
	if !h.validAttempt(ctx, attempt) {
		return nil, kubeobserve.ErrInvalidConfig
	}
	deadline, bounded := ctx.Deadline()
	if !bounded || !deadline.Equal(attempt.DispatchBefore) || deadline.Sub(h.now()) > managedHTTPSDispatchWindow {
		return nil, kubeobserve.ErrInvalidConfig
	}
	key := managedHTTPSKey(attempt)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.active[key] != nil || h.updates[key] != nil || ctx.Err() != nil || !h.now().Before(deadline) || !managedHTTPSWriterContext(ctx) {
		return nil, kubeobserve.ErrManagedHTTPSPending
	}
	actor, exists := h.credentials[ctx]
	if !exists || (attempt.Auditless && actor.CredentialID == "") {
		return nil, kubeobserve.ErrManagedHTTPSPending
	}
	armed := managedHTTPSCreateArming{Version: managedHTTPSAdmissionVersion, Attempt: attempt, Actor: actor}
	created, err := h.createManagedHTTPSRecord(h.armingName(attempt.AuditID), armed)
	if err != nil || !created || ctx.Err() != nil || !h.now().Before(deadline) {
		return nil, kubeobserve.ErrManagedHTTPSPending
	}
	lease := &managedHTTPSAdmissionLease{armed: armed, ctx: ctx}
	h.active[key] = lease
	return func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.active[key] == lease {
			delete(h.active, key)
		}
	}, nil
}

func (h *ManagedHTTPSAdmission) validAttempt(ctx context.Context, a kubeobserve.ManagedHTTPSCreateAttempt) bool {
	return h != nil && ctx != nil && ctx.Err() == nil && a.Valid() && a.ClusterID == h.config.ClusterID &&
		a.InstallationID == h.config.InstallationID && a.Auditless == (h.config.ReadAudit == nil)
}

func managedHTTPSKey(a kubeobserve.ManagedHTTPSCreateAttempt) managedHTTPSAdmissionKey {
	return managedHTTPSAdmissionKey{kind: a.Kind, namespace: a.Namespace, name: a.Name}
}

func (h *ManagedHTTPSAdmission) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	serveNativeReview(w, r, ManagedHTTPSCreatePath, h.evaluate, managedHTTPSAdmissionUnavailable)
}

func (h *ManagedHTTPSAdmission) evaluate(ctx context.Context, req nativeCreateRequest) response {
	if req.Operation == "UPDATE" {
		return h.evaluateUpdate(ctx, req)
	}
	out := response{UID: req.UID}
	// Check the standard CREATE options now and match the explicit field
	// manager to the armed request below.
	manager := req.Options.FieldManager
	req.Options.FieldManager = ""
	if !req.validCreate() || req.DryRun {
		out.Status = &status{Code: http.StatusBadRequest, Reason: "BadRequest", Message: "unsupported managed HTTPS CREATE"}
		return out
	}
	if req.User.Username != h.config.Writer.Username || req.User.UID != h.config.Writer.UID {
		out.Status = denied("managed HTTPS CREATE requires the installed writer")
		return out
	}
	key := managedHTTPSAdmissionKey{kind: req.Kind.Kind, namespace: req.Namespace, name: req.Name}
	h.mu.Lock()
	lease := h.active[key]
	ready := h.leaseReady(ctx, lease)
	h.mu.Unlock()
	if !ready {
		out.Status = denied("managed HTTPS CREATE requires an active preparation")
		return out
	}
	if !req.User.matches(lease.armed.Actor) {
		out.Status = denied("managed HTTPS CREATE requires the prepared writer credential")
		return out
	}
	attempt := lease.armed.Attempt
	if manager != attempt.CreateFieldManager() {
		out.Status = denied("managed HTTPS CREATE requires the prepared field manager")
		return out
	}
	group, version, grouped := strings.Cut(attempt.APIVersion, "/")
	if !grouped {
		group, version = "", attempt.APIVersion
	}
	if req.Kind != (groupVersionKind{Group: group, Version: version, Kind: attempt.Kind}) ||
		req.Resource != (groupVersionResource{Group: group, Version: version, Resource: attempt.Resource}) {
		out.Status = denied("managed HTTPS CREATE names a different resource")
		return out
	}
	ctx, cancel := context.WithDeadline(ctx, attempt.DispatchBefore)
	defer cancel()
	plan, err := h.config.ResolveAuthorizedRoute(ctx, attempt)
	if err != nil || plan == nil || ctx.Err() != nil {
		out.Status = managedHTTPSAdmissionUnavailable()
		out.AuditAnnotations = map[string]string{managedHTTPSRefusalAnnotation: attempt.AuditID}
		return out
	}
	candidate, err := plan.CheckCreateAdmission(attempt, req.Object)
	if err != nil {
		out.Status = denied("managed HTTPS CREATE differs from its preparation")
		return out
	}
	if h.config.CheckWorkload(ctx, plan) != nil || ctx.Err() != nil {
		out.Status = managedHTTPSAdmissionUnavailable()
		out.AuditAnnotations = map[string]string{managedHTTPSRefusalAnnotation: attempt.AuditID}
		return out
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.active[key] != lease || !h.leaseReady(ctx, lease) || !h.recordManagedHTTPSAllowed(lease.armed, req.UID, string(candidate)) ||
		!h.leaseReady(ctx, lease) {
		out.Status = managedHTTPSAdmissionUnavailable()
		return out
	}
	out.AuditAnnotations = map[string]string{managedHTTPSWitnessAnnotation: managedHTTPSAuditWitness(attempt.AuditID, req.UID, string(candidate))}
	out.Allowed = true
	return out
}

func (h *ManagedHTTPSAdmission) leaseReady(ctx context.Context, lease *managedHTTPSAdmissionLease) bool {
	return lease != nil && lease.ctx.Err() == nil && ctx.Err() == nil && h.now().Before(lease.armed.Attempt.DispatchBefore)
}

func managedHTTPSAdmissionUnavailable() *status {
	return &status{Code: http.StatusServiceUnavailable, Reason: "ServiceUnavailable", Message: "managed HTTPS CREATE authority is unavailable"}
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package jobadmission validates Kubernetes Job name arbitration in a pinned
// namespace. Names beginning iori-job- are reserved in that namespace. The
// caller authenticates the kube-apiserver peer and installs
// fail-closed webhook rules for jobs, jobs/status, namespaces, namespaces/status
// and namespaces/finalize. Rules must cover both contenders and all deletion
// paths without relying on mutable object or namespace labels.
package jobadmission

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"mime"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/distribution/reference"
)

const (
	reviewVersion  = "admission.k8s.io/v1"
	maxReviewSize  = 3 << 20
	reviewTimeout  = 5 * time.Second
	reservedPrefix = "iori-job-"
)

var (
	identityToken = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)
	namespaceName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	protectedName = regexp.MustCompile(`^iori-job-[0-9a-f]{52}$`)
	labelToken    = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$`)
	labelDNS      = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)
	userName      = regexp.MustCompile(`^[!-~]{1,253}$`)
)

// ReservationReader performs a read of the exact physical slot, with the same
// committed WAL authority used to issue the immutable dispatch ticket.
type ReservationReader interface {
	ReadSlot(context.Context, jobledger.Slot) (*jobledger.Entry, error)
}

type ActivationReader interface {
	ReadOpenActivation(context.Context, jobledger.Gate) (string, error)
}

// NamespaceVerifier checks the live Namespace in the installed cluster using a
// Most Recent read. It checks the exact name, UID, Active phase and absence of
// deletion. A mismatch returns jobledger.ErrDenied.
type NamespaceVerifier interface {
	VerifyNamespace(context.Context, jobledger.Slot) error
}

// retainedJobReader is the installed Kubernetes backend's read-only view
// of a protected Job in the pinned namespace lifetime.
type retainedJobReader interface {
	Read(context.Context, jobledger.Ticket) (jobledger.Physical, error)
}

// RunTemplateVerifier checks the complete post-mutation PodTemplate against
// the approved pre-default render identified by Ticket.ChangeDigest. It permits
// only the installed Kubernetes defaults and approved admission mutations. A
// mismatch returns jobledger.ErrDenied. Verification must be read-only.
type RunTemplateVerifier interface {
	VerifyRunTemplate(context.Context, jobledger.Ticket, json.RawMessage) error
}

// TrustedRunTemplateVerifier also rechecks active policy and fresh OCI
// provenance for the exact protected application image at native admission.
type TrustedRunTemplateVerifier interface {
	VerifyTrustedRunTemplate(context.Context, jobledger.Entry, json.RawMessage) error
}

type ActivatedRunTemplateVerifier interface {
	VerifyActivatedRunTemplate(context.Context, jobledger.Entry, json.RawMessage) error
}

// Identity is the username and UID in the API server's authenticated userInfo.
// UID is empty only when the installed authenticator supplies no UID.
type Identity struct {
	Username string `json:"username"`
	UID      string `json:"uid,omitempty"`
}

// Config binds one installation and namespace lifetime, and the exact native
// principals allowed to create reserved Jobs and write their status.
type Config struct {
	InstallationID, ClusterID, Namespace, NamespaceUID string
	SentinelImage                                      string
	MatchLabels                                        map[string]string
	ProtectedLaunch                                    bool
	Writer, StatusWriter                               Identity
	Reservations                                       ReservationReader
	NamespaceVerifier                                  NamespaceVerifier
	RunTemplates                                       RunTemplateVerifier
}

type handler struct{ cfg Config }

// New constructs a validating AdmissionReview v1 HTTP handler.
func New(cfg Config) (http.Handler, error) {
	verifier, err := newHandler(cfg)
	if err != nil {
		return nil, err
	}
	return verifier, nil
}

func newHandler(cfg Config) (*handler, error) {
	if !identityToken.MatchString(cfg.InstallationID) || !identityToken.MatchString(cfg.ClusterID) || !namespaceName.MatchString(cfg.Namespace) ||
		!identityToken.MatchString(cfg.NamespaceUID) || !validIdentity(cfg.Writer) || !validIdentity(cfg.StatusWriter) ||
		cfg.Writer.Username == cfg.StatusWriter.Username || cfg.Reservations == nil || cfg.NamespaceVerifier == nil ||
		cfg.RunTemplates == nil || len(cfg.MatchLabels) == 0 {
		return nil, errors.New("invalid Job admission installation")
	}
	if _, err := spec.ParseImage(cfg.SentinelImage); err != nil {
		return nil, errors.New("sentinel image must be a canonical digest-pinned reference")
	}
	ref, err := reference.ParseNormalizedNamed(cfg.SentinelImage)
	if err != nil || ref.String() != cfg.SentinelImage {
		return nil, errors.New("sentinel image must be a canonical digest-pinned reference")
	}
	for key, value := range cfg.MatchLabels {
		name := key
		if prefix, suffix, qualified := strings.Cut(key, "/"); qualified {
			if len(prefix) > 253 || !labelDNS.MatchString(prefix) {
				return nil, errors.New("invalid Job admission match label")
			}
			name = suffix
		}
		if !labelToken.MatchString(name) || (value != "" && !labelToken.MatchString(value)) {
			return nil, errors.New("invalid Job admission match label")
		}
	}
	cfg.MatchLabels = maps.Clone(cfg.MatchLabels)
	return &handler{cfg: cfg}, nil
}

func validIdentity(identity Identity) bool {
	return userName.MatchString(identity.Username) && (identity.UID == "" || identityToken.MatchString(identity.UID))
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
	Kind        groupVersionKind      `json:"kind"`
	Resource    groupVersionResource  `json:"resource"`
	SubResource string                `json:"subResource"`
	RequestKind *groupVersionKind     `json:"requestKind"`
	RequestRes  *groupVersionResource `json:"requestResource"`
	RequestSub  string                `json:"requestSubResource"`
	Operation   string                `json:"operation"`
	Name        string                `json:"name"`
	Namespace   string                `json:"namespace"`
	User        Identity              `json:"userInfo"`
	DryRun      bool                  `json:"dryRun"`
	Object      json.RawMessage       `json:"object"`
	OldObject   json.RawMessage       `json:"oldObject"`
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
	AuditAnnotations map[string]string `json:"auditAnnotations,omitempty"`
}

type status struct {
	Code    int    `json:"code"`
	Reason  string `json:"reason"`
	Message string `json:"message"`
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	serveReview(w, r, h.evaluate)
}

func serveReview(w http.ResponseWriter, r *http.Request, evaluate func(context.Context, request) (map[string]string, *status)) {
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
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxReviewSize))
	var tooLarge *http.MaxBytesError
	var in review
	switch {
	case ctx.Err() != nil:
		http.Error(w, "admission request expired", http.StatusRequestTimeout)
		return
	case errors.As(err, &tooLarge):
		http.Error(w, "admission review is too large", http.StatusRequestEntityTooLarge)
		return
	case err != nil || json.Unmarshal(body, &in) != nil || in.APIVersion != reviewVersion ||
		in.Kind != "AdmissionReview" || in.Response != nil || in.Request == nil ||
		in.Request.UID == "" || strings.TrimSpace(in.Request.UID) != in.Request.UID:
		http.Error(w, "invalid admission review", http.StatusBadRequest)
		return
	}
	audit, rejected := evaluate(ctx, *in.Request)
	if ctx.Err() != nil {
		http.Error(w, "admission request expired", http.StatusRequestTimeout)
		return
	}
	out := response{UID: in.Request.UID, Allowed: rejected == nil, Status: rejected, AuditAnnotations: audit}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(review{APIVersion: reviewVersion, Kind: "AdmissionReview", Response: &out})
}

func (h *handler) evaluate(ctx context.Context, req request) (map[string]string, *status) {
	switch {
	case req.converted():
		return nil, badRequest("converted admission operation")
	case req.Kind == (groupVersionKind{"batch", "v1", "Job"}) &&
		req.Resource == (groupVersionResource{"batch", "v1", "jobs"}):
		return h.validateJob(ctx, req)
	case req.Kind == (groupVersionKind{"", "v1", "Namespace"}) &&
		req.Resource == (groupVersionResource{"", "v1", "namespaces"}):
		return nil, h.validateNamespace(req)
	default:
		return nil, badRequest("unsupported admission resource")
	}
}

func (req request) converted() bool {
	return (req.RequestKind != nil && *req.RequestKind != req.Kind) ||
		(req.RequestRes != nil && *req.RequestRes != req.Resource) ||
		(req.RequestSub != "" && req.RequestSub != req.SubResource)
}

func badRequest(message string) *status {
	return &status{Code: http.StatusBadRequest, Reason: "BadRequest", Message: message}
}

func forbidden(message string) *status {
	return &status{Code: http.StatusForbidden, Reason: "Forbidden", Message: message}
}

func checkEvidence(err error, message string) *status {
	if errors.Is(err, jobledger.ErrDenied) || errors.Is(err, jobledger.ErrConflict) || errors.Is(err, jobledger.ErrStale) {
		return forbidden(message + " did not match")
	}
	return &status{Code: http.StatusServiceUnavailable, Reason: "ServiceUnavailable", Message: message + " unavailable"}
}

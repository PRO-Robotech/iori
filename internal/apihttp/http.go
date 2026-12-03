// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/google/uuid"
	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/wirejson"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	maxBody       = 256 << 10
	attemptBudget = 3 * time.Second
)

var (
	envPath           = regexp.MustCompile(`^/iori/v1/environments/[^/:]+(?::(validateSpec|replaceSpec|confirmRegistration|assignController))?$`)
	envRecordsPath    = regexp.MustCompile(`^/iori/v1/environments/[^/:]+/(specRevisions|auditEvents)(?:/([^/:]+))?$`)
	envAssignmentPath = regexp.MustCompile(`^/iori/v1/environments/[^/:]+/controllerAssignment$`)
	envStatusPath     = regexp.MustCompile(`^/iori/v1/environments/[^/:]+/status$`)
	appPath           = regexp.MustCompile(`^/iori/v1/applications/[^/:]+(?::(confirmRegistration))?$`)
	vaultItemPath     = regexp.MustCompile(`^/iori/v1/(secrets|configs)/[^/:]+(?::(readValue))?$`)
	opPath            = regexp.MustCompile(`^/operations/[^/:]+(?::(cancel))?$`)
)

// New registers the generated handlers through the same edge used by the server.
func New(svc *service.Service, authority access.Authority, ceremonyAvailable bool) (http.Handler, error) {
	return NewWithAdmission(svc, authority, ceremonyAvailable, nil)
}

// NewWithAdmission allows the serving process to stop admitting new requests
// while completing requests that have already entered the public API.
func NewWithAdmission(svc *service.Service, authority access.Authority, ceremonyAvailable bool, accepting func() bool) (http.Handler, error) {
	if svc == nil || authority == nil {
		return nil, errors.New("HTTP edge requires its service and credential authority")
	}
	mux := runtime.NewServeMux(
		runtime.WithMarshalerOption(runtime.MIMEWildcard, &gatewayJSON{}),
		runtime.WithErrorHandler(gatewayError),
		runtime.WithDisablePathLengthFallback(),
	)
	if err := ioriv1.RegisterEnvironmentServiceHandlerServer(context.Background(), mux, svc); err != nil {
		return nil, err
	}
	if err := operation.RegisterOperationServiceHandlerServer(context.Background(), mux, svc.Operations()); err != nil {
		return nil, err
	}
	applications := svc.Applications()
	if applications != nil {
		if err := ioriv1.RegisterApplicationServiceHandlerServer(context.Background(), mux, applications); err != nil {
			return nil, err
		}
	}
	secrets, configs := svc.Secrets(), svc.Configs()
	if secrets != nil && configs != nil {
		if err := ioriv1.RegisterSecretServiceHandlerServer(context.Background(), mux, secrets); err != nil {
			return nil, err
		}
		if err := ioriv1.RegisterConfigServiceHandlerServer(context.Background(), mux, configs); err != nil {
			return nil, err
		}
	}
	return &edge{
		next: mux, authority: authority, ceremonyAvailable: ceremonyAvailable, accepting: accepting,
		reservationsEnabled: applications != nil, confirmationEnabled: svc.ConfirmationEnabled(), catalogEnabled: svc.CatalogEnabled(),
		historyEnabled: svc.HistoryEnabled(), auditEnabled: svc.AuditEnabled(), assignmentsEnabled: svc.AssignmentsEnabled(),
		statusEnabled: svc.StatusEnabled(), vaultEnabled: secrets != nil && configs != nil,
	}, nil
}

type edge struct {
	next                http.Handler
	authority           access.Authority
	accepting           func() bool
	ceremonyAvailable   bool
	reservationsEnabled bool
	confirmationEnabled bool
	catalogEnabled      bool
	historyEnabled      bool
	auditEnabled        bool
	assignmentsEnabled  bool
	statusEnabled       bool
	vaultEnabled        bool
}

func (e *edge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	requestID := uuid.NewString()
	w.Header().Set("X-Request-Id", requestID)
	w.Header().Set("Cache-Control", "no-store")
	deadline := time.Now().Add(attemptBudget)
	shape, match := e.route(r.Method, r.URL.Path)
	if !match {
		writeError(w, apierror.NotFound())
		return
	}
	if e.accepting != nil && !e.accepting() {
		writeError(w, apierror.Dependency())
		return
	}
	if r.URL.RawPath != "" || r.URL.ForceQuery || len(r.Header.Values("X-HTTP-Method-Override")) != 0 {
		writeError(w, apierror.Detail(codes.InvalidArgument, "BAD_REQUEST", "ambiguous request address", "fix_input", false))
		return
	}
	auth := r.Header.Values("Authorization")
	if len(auth) != 1 {
		writeError(w, apierror.Authentication())
		return
	}
	scheme, bearer, found := strings.Cut(auth[0], " ")
	if !found || !strings.EqualFold(scheme, "Bearer") || bearer == "" || strings.ContainsAny(bearer, " \t\r\n,") {
		writeError(w, apierror.Authentication())
		return
	}
	ctx, cancel := context.WithDeadline(access.WithTraceID(r.Context(), requestID), deadline)
	defer cancel()
	actor, err := e.authority.Authenticate(ctx, bearer)
	if errors.Is(err, access.ErrUnauthenticated) {
		writeError(w, apierror.Authentication())
		return
	}
	if err != nil {
		writeError(w, apierror.Dependency())
		return
	}
	if actor.SubjectID == "" || actor.ClientID == "" || !actor.ExpiresAt.After(time.Now()) {
		writeError(w, apierror.Authentication())
		return
	}
	if strings.HasPrefix(actor.SubjectID, "user:") && actor.Level < 1 {
		if !e.ceremonyAvailable {
			writeError(w, apierror.Authentication())
			return
		}
		w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_user_authentication", acr_values="1"`)
		writeError(w, status.Error(codes.Unauthenticated, "authentication level is insufficient"))
		return
	}
	if err := e.validateQuery(r); err != nil {
		writeError(w, err)
		return
	}
	authorized, cancelAuthorization := context.WithDeadline(ctx, actor.ExpiresAt)
	defer cancelAuthorization()
	raw, err := readBody(w, r, shape)
	if err != nil {
		writeError(w, err)
		return
	}
	var key string
	if (r.Method == http.MethodPost && (r.URL.Path == "/iori/v1/applications" || r.URL.Path == "/iori/v1/environments" ||
		strings.HasSuffix(r.URL.Path, ":replaceSpec") || strings.HasSuffix(r.URL.Path, ":confirmRegistration") ||
		strings.HasSuffix(r.URL.Path, ":assignController"))) || e.vaultMutation(r.Method, r.URL.Path) {
		values := r.Header.Values("Idempotency-Key")
		if len(values) == 1 {
			key = values[0]
		}
	}
	req := r.Clone(service.WithAttempt(authorized, actor, requestID, key, store.PublicAudience))
	req.Body = io.NopCloser(bytes.NewReader(raw))
	req.Header = http.Header{"Content-Type": {"application/json"}}
	e.next.ServeHTTP(w, req)
}

func (e *edge) route(method, path string) (protoreflect.MessageDescriptor, bool) {
	if e.vaultEnabled {
		if shape, matched := vaultRoute(method, path); matched {
			return shape, true
		}
	}
	if e.reservationsEnabled && method == http.MethodPost {
		switch path {
		case "/iori/v1/applications":
			return (*ioriv1.CreateApplicationRequest)(nil).ProtoReflect().Descriptor(), true
		case "/iori/v1/environments":
			return (*ioriv1.CreateEnvironmentRequest)(nil).ProtoReflect().Descriptor(), true
		}
	}
	if e.catalogEnabled && method == http.MethodGet && (path == "/iori/v1/applications" || path == "/iori/v1/environments") {
		return nil, true
	}
	if match := appPath.FindStringSubmatch(path); match != nil {
		if match[1] == "confirmRegistration" {
			return (*ioriv1.ConfirmRegistrationInput)(nil).ProtoReflect().Descriptor(), e.confirmationEnabled && method == http.MethodPost
		}
		return nil, e.catalogEnabled && method == http.MethodGet
	}
	if match := envPath.FindStringSubmatch(path); match != nil {
		switch match[1] {
		case "validateSpec":
			return (*ioriv1.ApplicationSpec)(nil).ProtoReflect().Descriptor(), method == http.MethodPost
		case "replaceSpec":
			return (*ioriv1.ReplaceSpecInput)(nil).ProtoReflect().Descriptor(), method == http.MethodPost
		case "confirmRegistration":
			return (*ioriv1.ConfirmRegistrationInput)(nil).ProtoReflect().Descriptor(), e.confirmationEnabled && method == http.MethodPost
		case "assignController":
			return (*ioriv1.AssignmentInput)(nil).ProtoReflect().Descriptor(), e.assignmentsEnabled && method == http.MethodPost
		default:
			return nil, method == http.MethodGet
		}
	}
	if method == http.MethodGet {
		if e.assignmentsEnabled && envAssignmentPath.MatchString(path) {
			return nil, true
		}
		if e.statusEnabled && envStatusPath.MatchString(path) {
			return nil, true
		}
		if match := envRecordsPath.FindStringSubmatch(path); match != nil {
			if match[1] == "specRevisions" {
				return nil, e.historyEnabled
			}
			return nil, match[2] == "" && e.auditEnabled
		}
	}
	if match := opPath.FindStringSubmatch(path); match != nil {
		if match[1] == "cancel" {
			return nil, method == http.MethodPost
		}
		return nil, method == http.MethodGet
	}
	return nil, false
}

func (e *edge) validateQuery(r *http.Request) error {
	if e.vaultEnabled && r.Method == http.MethodDelete && vaultItemPath.MatchString(r.URL.Path) {
		value, found := strings.CutPrefix(r.URL.RawQuery, "expectedVersion=")
		if !found || !positiveDecimal(value) {
			return apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/expectedVersion", "FORMAT", "use a positive decimal version")
		}
		return nil
	}
	record := envRecordsPath.FindStringSubmatch(r.URL.Path)
	if record != nil && record[2] != "" {
		if err := validateRevision(record[2]); err != nil {
			return err
		}
	}
	if r.URL.RawQuery == "" {
		return nil
	}
	invalid := func() error {
		return apierror.Detail(codes.InvalidArgument, "BAD_REQUEST", "invalid query parameters", "fix_input", false)
	}
	if e.statusEnabled && envStatusPath.MatchString(r.URL.Path) {
		value, found := strings.CutPrefix(r.URL.RawQuery, "revision=")
		if !found || strings.ContainsAny(value, "&;=") {
			return invalid()
		}
		return validateRevision(value)
	}
	var parent string
	if e.vaultEnabled && r.Method == http.MethodGet {
		if vaultCollection(r.URL.Path) {
			parent = "environmentId"
		}
		if match := vaultItemPath.FindStringSubmatch(r.URL.Path); match != nil && match[1] == "configs" && match[2] == "" {
			value, found := strings.CutPrefix(r.URL.RawQuery, "includeValues=")
			if !found || (value != "true" && value != "false") {
				return invalid()
			}
			return nil
		}
	}
	if e.catalogEnabled && r.Method == http.MethodGet {
		switch r.URL.Path {
		case "/iori/v1/applications":
			parent = "projectId"
		case "/iori/v1/environments":
			parent = "applicationId"
		}
	}
	if parent == "" && (record == nil || record[2] != "") {
		return invalid()
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return invalid()
	}
	for key, values := range query {
		if len(values) != 1 || (key != "pageSize" && key != "pageToken" && (parent == "" || key != parent && key != "filter")) {
			return invalid()
		}
		if key == "pageSize" {
			value, err := strconv.ParseInt(values[0], 10, 32)
			if err != nil || strconv.FormatInt(value, 10) != values[0] {
				return invalid()
			}
		}
	}
	return nil
}

func vaultCollection(path string) bool {
	return path == "/iori/v1/secrets" || path == "/iori/v1/configs"
}

func (e *edge) vaultMutation(method, path string) bool {
	return e.vaultEnabled && ((method == http.MethodPost && vaultCollection(path)) ||
		((method == http.MethodPatch || method == http.MethodDelete) && vaultItemPath.MatchString(path)))
}

func vaultRoute(method, path string) (protoreflect.MessageDescriptor, bool) {
	if vaultCollection(path) {
		if method == http.MethodPost {
			return (*ioriv1.CreateVaultItemRequest)(nil).ProtoReflect().Descriptor(), true
		}
		return nil, method == http.MethodGet
	}
	match := vaultItemPath.FindStringSubmatch(path)
	if match == nil {
		return nil, false
	}
	if match[2] != "" {
		return (*ioriv1.ReadSecretValueInput)(nil).ProtoReflect().Descriptor(), match[1] == "secrets" && method == http.MethodPost
	}
	if method == http.MethodPatch {
		return (*ioriv1.UpdateVaultItemInput)(nil).ProtoReflect().Descriptor(), true
	}
	return nil, method == http.MethodGet || method == http.MethodDelete
}

func validateRevision(value string) error {
	if !positiveDecimal(value) {
		return apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/revision", "FORMAT", "use a positive decimal revision")
	}
	return nil
}

func positiveDecimal(value string) bool {
	number, err := strconv.ParseInt(value, 10, 64)
	return err == nil && number > 0 && strconv.FormatInt(number, 10) == value
}

func readBody(w http.ResponseWriter, r *http.Request, shape protoreflect.MessageDescriptor) ([]byte, error) {
	if len(r.Header.Values("Content-Encoding")) != 0 {
		return nil, apierror.Detail(codes.InvalidArgument, "UNSUPPORTED_MEDIA_TYPE", "compressed bodies are not supported", "fix_input", false)
	}
	contentType := r.Header.Values("Content-Type")
	if shape != nil || r.ContentLength != 0 || len(contentType) != 0 {
		if len(contentType) != 1 {
			return nil, apierror.Detail(codes.InvalidArgument, "UNSUPPORTED_MEDIA_TYPE", "use one application/json content type", "fix_input", false)
		}
		mediaType, params, err := mime.ParseMediaType(contentType[0])
		charset, hasCharset := params["charset"]
		if err != nil || mediaType != "application/json" || len(params) > 1 || (len(params) == 1 && (!hasCharset || !strings.EqualFold(charset, "utf-8"))) {
			return nil, apierror.Detail(codes.InvalidArgument, "UNSUPPORTED_MEDIA_TYPE", "use application/json with UTF-8", "fix_input", false)
		}
	}
	body := http.MaxBytesReader(w, r.Body, maxBody)
	defer body.Close()
	raw, err := io.ReadAll(body)
	var limit *http.MaxBytesError
	if errors.As(err, &limit) {
		return nil, apierror.Detail(codes.InvalidArgument, "PAYLOAD_TOO_LARGE", "request body exceeds 256 KiB", "fix_input", false)
	}
	if err != nil {
		return nil, wirejson.BadBody("", "FORMAT", "request body is unreadable")
	}
	if shape == nil {
		if r.Method != http.MethodDelete {
			raw = bytes.TrimSpace(raw)
		}
		if len(raw) == 0 || (r.Method == http.MethodPost && bytes.Equal(raw, []byte("{}"))) {
			return raw, nil
		}
		return nil, wirejson.BadBody("", "UNKNOWN", "request body is not allowed")
	}
	return raw, wirejson.Validate(raw, shape)
}

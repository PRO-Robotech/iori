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

	"github.com/PRO-Robotech/corelib/acrlevel"
	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/google/uuid"
	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"google.golang.org/grpc/codes"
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
	envPath                 = regexp.MustCompile(`^/iori/v1/environments/[^/:]+(?::(validateSpec|replaceSpec|confirmRegistration|assignController|prepareDeletion|completeDeletion))?$`)
	envRecordsPath          = regexp.MustCompile(`^/iori/v1/environments/[^/:]+/(specRevisions|auditEvents)(?:/([^/:]+))?$`)
	envAssignmentPath       = regexp.MustCompile(`^/iori/v1/environments/[^/:]+/controllerAssignment$`)
	envMigrationPath        = regexp.MustCompile(`^/iori/v1/environments/[^/:]+/databaseMigration(:approve)?$`)
	envStatusPath           = regexp.MustCompile(`^/iori/v1/environments/[^/:]+/status$`)
	appPath                 = regexp.MustCompile(`^/iori/v1/applications/[^/:]+(?::(confirmRegistration|enrollWorkloadIdentity))?$`)
	vaultItemPath           = regexp.MustCompile(`^/iori/v1/(secrets|configs)/[^/:]+(?::(readValue|confirmRegistration))?$`)
	recoverRegistrationPath = regexp.MustCompile(`^/iori/v1/reservations/[^/:]+:recoverRegistration$`)
	opPath                  = regexp.MustCompile(`^/operations/[^/:]+(?::(cancel))?$`)
)

// New registers the generated handlers through the same edge used by the server.
func New(svc *service.Service, authority access.Authority, ceremonyAvailable bool) (http.Handler, error) {
	return NewWithAdmission(svc, authority, ceremonyAvailable, nil)
}

// NewWithAdmission allows the serving process to stop admitting new requests
// while completing requests that have already entered the public API.
func NewWithAdmission(svc *service.Service, authority access.Authority, ceremonyAvailable bool, accepting func() bool) (http.Handler, error) {
	return NewObserved(svc, authority, ceremonyAvailable, accepting, nil)
}

// NewObserved includes the whole HTTP request in the installed server's metrics.
func NewObserved(svc *service.Service, authority access.Authority, ceremonyAvailable bool, accepting func() bool, metrics *Metrics) (http.Handler, error) {
	return NewObservedWithVaultCredential(svc, authority, ceremonyAvailable, accepting, metrics, nil)
}

// NewObservedWithVaultCredential enables the protected Vault authorization
// profile alongside the ordinary public credential.
func NewObservedWithVaultCredential(svc *service.Service, authority access.Authority, ceremonyAvailable bool,
	accepting func() bool, metrics *Metrics, vaultCredentials VaultCredentialBinder,
) (http.Handler, error) {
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
		next: mux, authority: authority, ceremonyAvailable: ceremonyAvailable, accepting: accepting, metrics: metrics,
		vaultCredentials: vaultCredentials, observability: svc,
		reservationsEnabled: applications != nil, confirmationEnabled: svc.ConfirmationEnabled(), catalogEnabled: svc.CatalogEnabled(),
		workloadEnrollmentEnabled: svc.WorkloadEnrollmentEnabled(), environmentWithdrawalEnabled: svc.EnvironmentWithdrawalEnabled(),
		historyEnabled: svc.HistoryEnabled(), auditEnabled: svc.AuditEnabled(), assignmentsEnabled: svc.AssignmentsEnabled(),
		statusEnabled: svc.StatusEnabled(), vaultEnabled: secrets != nil && configs != nil,
	}, nil
}

type edge struct {
	next                         http.Handler
	observability                *service.Service
	authority                    access.Authority
	accepting                    func() bool
	metrics                      *Metrics
	ceremonyAvailable            bool
	reservationsEnabled          bool
	confirmationEnabled          bool
	workloadEnrollmentEnabled    bool
	environmentWithdrawalEnabled bool
	catalogEnabled               bool
	historyEnabled               bool
	auditEnabled                 bool
	assignmentsEnabled           bool
	statusEnabled                bool
	vaultEnabled                 bool
	vaultCredentials             VaultCredentialBinder
}

func (e *edge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	requestID := uuid.NewString()
	w.Header().Set("X-Request-Id", requestID)
	w.Header().Set("Cache-Control", "no-store")
	shape, rpc, match := e.route(r.Method, r.URL.Path)
	budget := attemptBudget
	if match {
		switch rpc {
		case ioriv1.EnvironmentService_PreviewDatabaseMigration_FullMethodName:
			budget = 9 * time.Second
		case ioriv1.EnvironmentService_ApproveDatabaseMigration_FullMethodName:
			budget = 18 * time.Second
		}
	}
	deadline := started.Add(budget)
	if !match {
		rpc = "unmatched"
	}
	// MaxBytesReader needs the underlying net/http writer to close an oversized
	// request correctly. Only response writes go through the status recorder.
	bodyWriter := w
	if e.metrics != nil {
		variant := "default"
		if rpc == ioriv1.ConfigService_Get_FullMethodName && r.URL.RawQuery == "includeValues=true" {
			variant = "values"
		}
		measured := &responseStatus{ResponseWriter: w}
		w = measured
		defer func() {
			e.metrics.observe(rpc, variant, measured.code, time.Since(started))
			if measured.code == http.StatusServiceUnavailable && measured.dependency != "" {
				e.metrics.observeOutage(rpc, requestID, measured.dependency)
			}
		}()
	}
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
	bearer, ok := bearerHeader(r.Header.Values("Authorization"))
	if !ok {
		writeError(w, apierror.Authentication())
		return
	}
	// The migration authority revalidates the exact installation through
	// multiple bounded provider calls. Keep the normal deadline for other RPCs.
	if budget > attemptBudget {
		err := http.NewResponseController(bodyWriter).SetWriteDeadline(deadline.Add(2 * time.Second))
		if err != nil && !errors.Is(err, http.ErrNotSupported) {
			writeError(w, apierror.Dependency())
			return
		}
	}
	ctx, cancel := context.WithDeadline(access.WithTraceID(r.Context(), requestID), deadline)
	defer cancel()
	actor, err := e.authority.Authenticate(ctx, bearer)
	if errors.Is(err, access.ErrUnauthenticated) {
		writeError(w, apierror.Authentication())
		return
	}
	if err != nil {
		writeError(w, apierror.DependencyFor(apierror.SourceKaname, err))
		return
	}
	if actor.SubjectID == "" || actor.ClientID == "" || !actor.ExpiresAt.After(time.Now()) {
		writeError(w, apierror.Authentication())
		return
	}
	minimumACR := "1"
	switch rpc {
	case ioriv1.EnvironmentService_Delete_FullMethodName, ioriv1.EnvironmentService_PrepareDeletion_FullMethodName, ioriv1.EnvironmentService_CompleteDeletion_FullMethodName:
		minimumACR = "2"
	}
	if strings.HasPrefix(actor.SubjectID, "user:") && actor.Level < acrlevel.Rank(minimumACR) {
		if !e.ceremonyAvailable {
			writeError(w, apierror.Authentication())
			return
		}
		w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_user_authentication", acr_values="`+minimumACR+`"`)
		writeError(w, apierror.InsufficientAuthentication())
		return
	}
	switch rpc {
	case applicationMetricsOperation, workloadUsageOperation, ingressLogsOperation, buildLogsOperation, applicationLogsOperation, databaseLogsOperation, databaseOrderStatusOperation, databaseMetricsOperation:
		if _, err := readBody(bodyWriter, r, nil); err != nil {
			writeError(w, err)
			return
		}
		authorized, cancelAuthorization := context.WithDeadline(ctx, actor.ExpiresAt)
		defer cancelAuthorization()
		req := r.WithContext(service.WithAttempt(authorized, actor, requestID, "", store.PublicAudience))
		switch rpc {
		case applicationMetricsOperation:
			e.serveApplicationMetrics(w, req)
		case workloadUsageOperation:
			e.serveWorkloadUsage(w, req)
		case ingressLogsOperation:
			e.serveIngressLogs(w, req)
		case databaseOrderStatusOperation:
			e.serveDatabaseOrderStatus(w, req)
		case databaseMetricsOperation:
			e.serveDatabaseMetrics(w, req)
		default:
			e.serveWorkloadLogs(w, req, rpc)
		}
		return
	}
	if err := e.validateQuery(r, rpc); err != nil {
		writeError(w, err)
		return
	}
	if usesHeavyQueryPool(rpc, r.URL.RawQuery) {
		ctx = store.WithHeavyQuery(ctx)
	}
	authorized, cancelAuthorization := context.WithDeadline(ctx, actor.ExpiresAt)
	defer cancelAuthorization()
	authorized, finishVault, err := e.attachVaultCredential(authorized, actor, r, rpc)
	if err != nil {
		writeError(w, err)
		return
	}
	if finishVault != nil {
		defer finishVault()
	}
	if rpc == ioriv1.ApplicationService_EnrollWorkloadIdentity_FullMethodName {
		registrationBearer, ok := bearerHeader(r.Header.Values(wirejson.RegistrationAuthorizationHeader))
		if !ok || len(registrationBearer) > 16<<10 {
			writeError(w, apierror.Authentication())
			return
		}
		authorized = service.WithWorkloadEnrollmentCredential(authorized, registrationBearer)
	}
	raw, err := readBody(bodyWriter, r, shape)
	if err != nil {
		writeError(w, err)
		return
	}
	var key string
	if rpc == ioriv1.ApplicationService_RecoverRegistration_FullMethodName {
		claim, err := wirejson.RegistrationRecoveryClaim(raw)
		if err != nil {
			writeError(w, err)
			return
		}
		keys := r.Header.Values("Idempotency-Key")
		registrationBearer, err := wirejson.RegistrationRecoveryCredential(claim, r.Header.Values(wirejson.RegistrationAuthorizationHeader), keys)
		if err != nil {
			writeError(w, err)
			return
		}
		if claim {
			if registrationBearer == bearer || actor.DirectAudience == "" {
				writeError(w, apierror.Authentication())
				return
			}
			if actor.Level < acrlevel.Rank("2") {
				if !e.ceremonyAvailable {
					writeError(w, apierror.Authentication())
					return
				}
				w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_user_authentication", acr_values="2"`)
				writeError(w, apierror.InsufficientAuthentication())
				return
			}
			key = keys[0]
			authorized = service.WithWorkloadEnrollmentCredential(authorized, registrationBearer)
		}
	} else if (r.Method == http.MethodPost && (r.URL.Path == "/iori/v1/applications" || r.URL.Path == "/iori/v1/environments" ||
		strings.HasSuffix(r.URL.Path, ":replaceSpec") || strings.HasSuffix(r.URL.Path, ":confirmRegistration") ||
		strings.HasSuffix(r.URL.Path, ":assignController"))) || e.vaultMutation(r.Method, r.URL.Path) ||
		rpc == ioriv1.EnvironmentService_ApproveDatabaseMigration_FullMethodName ||
		rpc == ioriv1.EnvironmentService_PrepareDeletion_FullMethodName || rpc == ioriv1.EnvironmentService_CompleteDeletion_FullMethodName ||
		rpc == ioriv1.ApplicationService_EnrollWorkloadIdentity_FullMethodName || rpc == ioriv1.EnvironmentService_Delete_FullMethodName {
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

func usesHeavyQueryPool(rpc, query string) bool {
	switch rpc {
	case ioriv1.ApplicationService_List_FullMethodName, ioriv1.EnvironmentService_List_FullMethodName,
		ioriv1.EnvironmentService_PreviewDatabaseMigration_FullMethodName, ioriv1.EnvironmentService_ApproveDatabaseMigration_FullMethodName,
		ioriv1.EnvironmentService_ValidateSpec_FullMethodName, ioriv1.EnvironmentService_ReplaceSpec_FullMethodName,
		ioriv1.EnvironmentService_ListSpecRevisions_FullMethodName, ioriv1.EnvironmentService_ListAuditEvents_FullMethodName,
		ioriv1.SecretService_List_FullMethodName, ioriv1.SecretService_Create_FullMethodName,
		ioriv1.SecretService_ReadValue_FullMethodName, ioriv1.SecretService_Update_FullMethodName, ioriv1.SecretService_Delete_FullMethodName,
		ioriv1.ConfigService_List_FullMethodName, ioriv1.ConfigService_Create_FullMethodName,
		ioriv1.ConfigService_Update_FullMethodName, ioriv1.ConfigService_Delete_FullMethodName:
		return true
	case ioriv1.ConfigService_Get_FullMethodName:
		return query == "includeValues=true"
	default:
		return false
	}
}

func (e *edge) route(method, path string) (protoreflect.MessageDescriptor, string, bool) {
	if method == http.MethodGet && e.observability != nil {
		if databaseOrderStatusPath.MatchString(path) {
			return nil, databaseOrderStatusOperation, true
		}
		if e.observability.DatabaseMetricsEnabled() && databaseMetricsPath.MatchString(path) {
			return nil, databaseMetricsOperation, true
		}
		if e.observability.ApplicationMetricsEnabled() && applicationMetricsPath.MatchString(path) {
			return nil, applicationMetricsOperation, true
		}
		if e.statusEnabled && workloadUsagePath.MatchString(path) {
			return nil, workloadUsageOperation, true
		}
		if e.observability.IngressLogsEnabled() && ingressLogsPath.MatchString(path) {
			return nil, ingressLogsOperation, true
		}
		if e.observability.WorkloadLogsEnabled() {
			if operation := workloadLogsOperation(path); operation != "" {
				return nil, operation, true
			}
		}
	}
	if e.vaultEnabled {
		if shape, rpc, matched := vaultRoute(method, path); matched {
			if strings.HasSuffix(path, ":confirmRegistration") && !e.confirmationEnabled {
				return nil, "", false
			}
			return shape, rpc, true
		}
	}
	if e.reservationsEnabled && method == http.MethodPost {
		if e.confirmationEnabled && recoverRegistrationPath.MatchString(path) {
			return (*ioriv1.RecoverRegistrationInput)(nil).ProtoReflect().Descriptor(), ioriv1.ApplicationService_RecoverRegistration_FullMethodName, true
		}
		switch path {
		case "/iori/v1/applications":
			return (*ioriv1.CreateApplicationRequest)(nil).ProtoReflect().Descriptor(), ioriv1.ApplicationService_Create_FullMethodName, true
		case "/iori/v1/environments":
			return (*ioriv1.CreateEnvironmentRequest)(nil).ProtoReflect().Descriptor(), ioriv1.EnvironmentService_Create_FullMethodName, true
		}
	}
	if e.catalogEnabled && method == http.MethodGet {
		switch path {
		case "/iori/v1/applications":
			return nil, ioriv1.ApplicationService_List_FullMethodName, true
		case "/iori/v1/environments":
			return nil, ioriv1.EnvironmentService_List_FullMethodName, true
		}
	}
	if match := appPath.FindStringSubmatch(path); match != nil {
		switch match[1] {
		case "confirmRegistration":
			return (*ioriv1.ConfirmRegistrationInput)(nil).ProtoReflect().Descriptor(), ioriv1.ApplicationService_ConfirmRegistration_FullMethodName, e.confirmationEnabled && method == http.MethodPost
		case "enrollWorkloadIdentity":
			return (*ioriv1.EnrollWorkloadIdentityInput)(nil).ProtoReflect().Descriptor(), ioriv1.ApplicationService_EnrollWorkloadIdentity_FullMethodName, e.workloadEnrollmentEnabled && method == http.MethodPost
		}
		return nil, ioriv1.ApplicationService_Get_FullMethodName, e.catalogEnabled && method == http.MethodGet
	}
	if match := envMigrationPath.FindStringSubmatch(path); match != nil {
		if match[1] == ":approve" {
			return (*ioriv1.ApproveDatabaseMigrationInput)(nil).ProtoReflect().Descriptor(), ioriv1.EnvironmentService_ApproveDatabaseMigration_FullMethodName, method == http.MethodPost
		}
		return nil, ioriv1.EnvironmentService_PreviewDatabaseMigration_FullMethodName, method == http.MethodGet
	}
	if match := envPath.FindStringSubmatch(path); match != nil {
		switch match[1] {
		case "prepareDeletion":
			return (*ioriv1.PrepareEnvironmentDeletionInput)(nil).ProtoReflect().Descriptor(), ioriv1.EnvironmentService_PrepareDeletion_FullMethodName, method == http.MethodPost && e.environmentWithdrawalEnabled
		case "completeDeletion":
			return (*ioriv1.CompleteEnvironmentDeletionInput)(nil).ProtoReflect().Descriptor(), ioriv1.EnvironmentService_CompleteDeletion_FullMethodName, method == http.MethodPost && e.environmentWithdrawalEnabled
		case "validateSpec":
			return (*ioriv1.ApplicationSpec)(nil).ProtoReflect().Descriptor(), ioriv1.EnvironmentService_ValidateSpec_FullMethodName, method == http.MethodPost
		case "replaceSpec":
			return (*ioriv1.ReplaceSpecInput)(nil).ProtoReflect().Descriptor(), ioriv1.EnvironmentService_ReplaceSpec_FullMethodName, method == http.MethodPost
		case "confirmRegistration":
			return (*ioriv1.ConfirmRegistrationInput)(nil).ProtoReflect().Descriptor(), ioriv1.EnvironmentService_ConfirmRegistration_FullMethodName, e.confirmationEnabled && method == http.MethodPost
		case "assignController":
			return (*ioriv1.AssignmentInput)(nil).ProtoReflect().Descriptor(), ioriv1.EnvironmentService_AssignController_FullMethodName, e.assignmentsEnabled && method == http.MethodPost
		default:
			if e.reservationsEnabled && method == http.MethodDelete {
				return nil, ioriv1.EnvironmentService_Delete_FullMethodName, true
			}
			return nil, ioriv1.EnvironmentService_Get_FullMethodName, method == http.MethodGet
		}
	}
	if method == http.MethodGet {
		if e.assignmentsEnabled && envAssignmentPath.MatchString(path) {
			return nil, ioriv1.EnvironmentService_GetControllerAssignment_FullMethodName, true
		}
		if e.statusEnabled && envStatusPath.MatchString(path) {
			return nil, ioriv1.EnvironmentService_GetRevisionStatus_FullMethodName, true
		}
		if match := envRecordsPath.FindStringSubmatch(path); match != nil {
			if match[1] == "specRevisions" {
				if match[2] == "" {
					return nil, ioriv1.EnvironmentService_ListSpecRevisions_FullMethodName, e.historyEnabled
				}
				return nil, ioriv1.EnvironmentService_GetSpecRevision_FullMethodName, e.historyEnabled
			}
			return nil, ioriv1.EnvironmentService_ListAuditEvents_FullMethodName, match[2] == "" && e.auditEnabled
		}
	}
	if match := opPath.FindStringSubmatch(path); match != nil {
		if match[1] == "cancel" {
			return nil, operation.OperationService_Cancel_FullMethodName, method == http.MethodPost
		}
		return nil, operation.OperationService_Get_FullMethodName, method == http.MethodGet
	}
	return nil, "", false
}

func (e *edge) validateQuery(r *http.Request, rpc string) error {
	if rpc == ioriv1.EnvironmentService_Delete_FullMethodName {
		query, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(query) != 2 || len(query["applicationId"]) != 1 || len(query["expectedRevision"]) != 1 {
			return apierror.Detail(codes.InvalidArgument, "BAD_REQUEST", "provide one application ID and expected revision", "fix_input", false)
		}
		value := query.Get("expectedRevision")
		if value != "0" && !positiveDecimal(value) {
			return apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/expectedRevision", "FORMAT", "use a nonnegative decimal revision")
		}
		return nil
	}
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
		if match := appPath.FindStringSubmatch(r.URL.Path); match != nil && match[1] == "" {
			if e.workloadEnrollmentEnabled && r.URL.RawQuery == "currentWorkloadEnrollment=true" {
				return nil
			}
			id, ok := strings.CutPrefix(r.URL.RawQuery, "workloadEnrollmentOperationId=")
			if !e.workloadEnrollmentEnabled || !ok || !ids.IsValid(id, "ior") {
				return invalid()
			}
			return nil
		}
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

type vaultRPCs struct{ list, create, confirm, get, update, delete string }

var vaultMethods = map[string]vaultRPCs{
	"secrets": {ioriv1.SecretService_List_FullMethodName, ioriv1.SecretService_Create_FullMethodName,
		ioriv1.SecretService_ConfirmRegistration_FullMethodName, ioriv1.SecretService_Get_FullMethodName,
		ioriv1.SecretService_Update_FullMethodName, ioriv1.SecretService_Delete_FullMethodName},
	"configs": {ioriv1.ConfigService_List_FullMethodName, ioriv1.ConfigService_Create_FullMethodName,
		ioriv1.ConfigService_ConfirmRegistration_FullMethodName, ioriv1.ConfigService_Get_FullMethodName,
		ioriv1.ConfigService_Update_FullMethodName, ioriv1.ConfigService_Delete_FullMethodName},
}

func vaultRoute(method, path string) (protoreflect.MessageDescriptor, string, bool) {
	if vaultCollection(path) {
		rpcs := vaultMethods[strings.TrimPrefix(path, "/iori/v1/")]
		if method == http.MethodPost {
			return (*ioriv1.CreateVaultItemRequest)(nil).ProtoReflect().Descriptor(), rpcs.create, true
		}
		return nil, rpcs.list, method == http.MethodGet
	}
	match := vaultItemPath.FindStringSubmatch(path)
	if match == nil {
		return nil, "", false
	}
	rpcs := vaultMethods[match[1]]
	switch match[2] {
	case "readValue":
		return (*ioriv1.ReadSecretValueInput)(nil).ProtoReflect().Descriptor(), ioriv1.SecretService_ReadValue_FullMethodName,
			match[1] == "secrets" && method == http.MethodPost
	case "confirmRegistration":
		return (*ioriv1.ConfirmVaultRegistrationInput)(nil).ProtoReflect().Descriptor(), rpcs.confirm, method == http.MethodPost
	}
	switch method {
	case http.MethodPatch:
		return (*ioriv1.UpdateVaultItemInput)(nil).ProtoReflect().Descriptor(), rpcs.update, true
	case http.MethodDelete:
		return nil, rpcs.delete, true
	default:
		return nil, rpcs.get, method == http.MethodGet
	}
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

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/wirejson"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// Policy owns no credentials and accepts no identity forwarded by a client.
// The two channels use different exact audiences and interactive client IDs.
type Policy struct {
	primary, catalog access.Authority
	rotating         *rotatingKanamePolicy
}

// NewPolicy binds the two independent Kaname audiences used by the gateway.
// Each route fails closed if its own authority is unavailable.
func NewPolicy(primary, catalog access.Authority) *Policy {
	return &Policy{primary: primary, catalog: catalog}
}

type scopeSource uint8

const (
	// A receipt's owner, an unconfirmed item's creator and an item's parent
	// can only be resolved by the service holding the transaction. Looking up
	// that data with a privileged gateway account would bypass its visibility rules.
	serviceDecision scopeSource = iota + 1
	queryParent
	bodyParent
	pathObject
)

type permission struct {
	source                  scopeSource
	kind, relation, visible string
	level                   int
}

func exactPermission(source scopeSource, kind, relation, visible string) permission {
	return permission{source: source, kind: kind, relation: relation, visible: visible, level: 1}
}

func envPermission(relation string) permission {
	return exactPermission(pathObject, "iori_environment", relation, "v_readenvironment")
}

var primaryPermissions = map[string]permission{
	"importApplicationImage":                      {source: pathObject, kind: "iori_application", relation: "v_publishimagerepository", level: 2},
	"ApplicationService_List":                     exactPermission(queryParent, "project", "viewer", "v_get"),
	"ApplicationService_Create":                   exactPermission(bodyParent, "project", "editor", "viewer"),
	"ApplicationService_Get":                      {source: serviceDecision, level: 1}, // registered or creator's own reservation
	"ApplicationService_ConfirmRegistration":      exactPermission(pathObject, "iori_application", "v_confirmapplicationregistration", ""),
	"ApplicationService_EnrollWorkloadIdentity":   exactPermission(pathObject, "iori_application", "v_confirmapplicationregistration", ""),
	registrationRecoveryRoute:                     {source: serviceDecision, level: 1},
	"EnvironmentService_List":                     exactPermission(queryParent, "iori_application", "v_listenvironments", "v_readapplication"),
	"EnvironmentService_Create":                   exactPermission(bodyParent, "iori_application", "v_reserveenvironment", "v_readapplication"),
	"EnvironmentService_Delete":                   {source: queryParent, kind: "iori_application", relation: "v_reserveenvironment", visible: "v_readapplication", level: 2},
	"EnvironmentService_PrepareDeletion":          {source: bodyParent, kind: "iori_application", relation: "v_reserveenvironment", visible: "v_readapplication", level: 2},
	"EnvironmentService_CompleteDeletion":         {source: bodyParent, kind: "iori_application", relation: "v_reserveenvironment", visible: "v_readapplication", level: 2},
	"EnvironmentService_Get":                      {source: serviceDecision, level: 1}, // possible creator-only draft
	"EnvironmentService_ConfirmRegistration":      {source: serviceDecision, level: 1}, // permission on owning application
	"EnvironmentService_PreviewDatabaseMigration": exactPermission(pathObject, "iori_environment", "v_writespec", "v_readenvironment"),
	"EnvironmentService_ApproveDatabaseMigration": exactPermission(pathObject, "iori_environment", "v_writespec", "v_readenvironment"),
	"EnvironmentService_ValidateSpec":             exactPermission(pathObject, "iori_environment", "v_writespec", "v_readenvironment"),
	"EnvironmentService_ReplaceSpec":              exactPermission(pathObject, "iori_environment", "v_writespec", "v_readenvironment"),
	"EnvironmentService_ListSpecRevisions":        envPermission("v_readspechistory"),
	"EnvironmentService_GetSpecRevision":          envPermission("v_readspechistory"),
	"EnvironmentService_GetRevisionStatus":        envPermission("v_readrevisionstatus"),
	applicationMetricsRoute:                       envPermission("v_readrevisionstatus"),
	"DatabaseMetrics_Read":                        envPermission("v_readrevisionstatus"),
	"WorkloadUsage_Read":                          envPermission("v_readrevisionstatus"),
	"IngressLogs_Read":                            envPermission("v_readingresslogs"),
	"BuildLogs_Read":                              envPermission("v_readbuildlogs"),
	"ApplicationLogs_Read":                        envPermission("v_readapplicationlogs"),
	"DatabaseOrderStatus_Read":                    exactPermission(pathObject, "iori_environment", "v_readenvironment", ""),
	"DatabaseLogs_Read":                           envPermission("v_readdatabaselogs"),
	"EnvironmentService_ListAuditEvents":          envPermission("v_readaudit"),
	"EnvironmentService_GetControllerAssignment":  envPermission("v_readassignment"),
	"EnvironmentService_AssignController":         envPermission("v_assigncontroller"),
	"SecretService_List":                          exactPermission(queryParent, "iori_environment", "v_listsecrets", ""),
	"SecretService_Create":                        exactPermission(bodyParent, "iori_environment", "v_createsecret", "v_readenvironment"),
	"SecretService_Get":                           {source: serviceDecision, level: 1}, // includes owned pending registrations
	"SecretService_Update":                        exactPermission(pathObject, "iori_secret", "v_updatesecret", ""),
	"SecretService_Delete":                        exactPermission(pathObject, "iori_secret", "v_deletesecret", ""),
	"SecretService_ConfirmRegistration":           {source: serviceDecision, level: 1},
	"SecretService_ReadValue":                     exactPermission(pathObject, "iori_secret", "v_readsecretvalue", ""),
	"ConfigService_List":                          exactPermission(queryParent, "iori_environment", "v_listconfigs", ""),
	"ConfigService_Create":                        exactPermission(bodyParent, "iori_environment", "v_createconfig", "v_readenvironment"),
	"ConfigService_Get":                           {source: serviceDecision, level: 1},
	"ConfigService_Update":                        exactPermission(pathObject, "iori_config", "v_updateconfig", ""),
	"ConfigService_Delete":                        exactPermission(pathObject, "iori_config", "v_deleteconfig", ""),
	"ConfigService_ConfirmRegistration":           {source: serviceDecision, level: 1},
	"OperationService_Get":                        {source: serviceDecision, level: 1},
	"OperationService_Cancel":                     {source: serviceDecision, level: 1},
}

// Handler-decided writes keep Kaname's grant and withdrawal semantics. In
// particular revoking a binding need not require a new grant of the same role.
var catalogPermissions = map[string]permission{
	"AuthorizeService_WhoAmI":           {source: serviceDecision, level: 1},
	"KanameCatalog_ListProjects":        {source: serviceDecision, level: 1},
	projectGrantsRoute:                  {source: serviceDecision, level: 1}, // Kaname checks the project and binding visibility per page.
	"ProjectService_Create":             exactPermission(bodyParent, "account", "editor", ""),
	"AccountService_Create":             {source: serviceDecision, level: 1},
	teamMemberRoute:                     {source: pathObject, kind: "account", relation: "viewer", level: 1},
	"MembershipService_Create":          {source: bodyParent, kind: "account", relation: "editor", level: 2},
	"ChildRegistrationService_Register": exactPermission(bodyParent, "project", "admin", ""),
	databaseRegistrationRoute:           {source: serviceDecision, level: 2}, // Kaname checks original authorship and the live exact grant.
	environmentWithdrawalRoute:          {source: serviceDecision, level: 2}, // Kaname verifies the signed intent and its current parent.
	"ServiceAccountService_Create":      exactPermission(bodyParent, "account", "service_account_creator", ""),
	"ServiceAccountService_Get":         exactPermission(pathObject, "iam_service_account", "v_get", ""),
	"SAKeyService_List":                 exactPermission(pathObject, "iam_service_account", "v_list", ""),
	"SAKeyService_Issue":                {source: pathObject, kind: "iam_service_account", relation: "v_update", level: 2},
	"OperationService_Get":              {source: serviceDecision, level: 1},
	"AccessBindingService_Get":          exactPermission(pathObject, "iam_access_binding", "v_get", ""),
	"AccessBindingService_Create":       {source: serviceDecision, level: 2},
	"AccessBindingService_Revoke":       {source: serviceDecision, level: 2},
}

var (
	scopeID           = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$")
	parentApplication = regexp.MustCompile("^iap-" + resourceIDSuffix + "$")
	parentEnvironment = regexp.MustCompile("^ien-" + resourceIDSuffix + "$")
)

func (p *Policy) Authorize(ctx context.Context, route Route, r *http.Request) (Authorization, error) {
	if p == nil || r == nil || r.URL == nil || !route.Protected {
		return Authorization{}, ErrForbidden
	}
	if p.rotating != nil {
		return p.rotating.authorize(ctx, route, r)
	}
	var authority access.Authority
	var rule permission
	switch route.Backend {
	case Iori:
		authority, rule = p.primary, primaryPermissions[route.Name]
		if route.registrationClaim {
			rule.level = 2
		}
		if route.Name == "ConfigService_Get" && r.URL.RawQuery == "includeValues=true" {
			rule = exactPermission(pathObject, "iori_config", "v_readconfigvalues", "v_readconfig")
		}
	case Catalog:
		authority, rule = p.catalog, catalogPermissions[route.Name]
		if route.Name == projectGrantsRoute && route.workloadGrant != nil {
			rule.level = 2
		}
	}
	if rule.level == 0 {
		return Authorization{}, ErrForbidden
	}
	if authority == nil {
		return Authorization{}, ErrUnavailable
	}
	headers := r.Header.Values("Authorization")
	if len(headers) != 1 {
		return Authorization{}, ErrUnauthorized
	}
	scheme, bearer, separated := strings.Cut(headers[0], " ")
	if !separated || !strings.EqualFold(scheme, "Bearer") || bearer == "" || len(bearer) > 16<<10 || strings.ContainsAny(bearer, " \t\r\n,") {
		return Authorization{}, ErrUnauthorized
	}
	if access.TraceIDFromContext(ctx) == "" {
		ctx = access.WithTraceID(ctx, rand.Text())
	}
	target := authorizationTargetFor(ctx, route, r)
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	actor, err := authority.Authenticate(ctx, bearer)
	if err != nil {
		return Authorization{}, authorityFailure(err)
	}
	user, ok := strings.CutPrefix(actor.SubjectID, "user:")
	if !ok || user == "" || actor.ClientID == "" || !time.Now().Before(actor.ExpiresAt) || actor.InstallationController {
		return Authorization{}, ErrUnauthorized
	}
	if route.registrationClaim && actor.DirectAudience == "" {
		return Authorization{}, ErrUnauthorized
	}
	if route.workloadGrant != nil && actor.SubjectID != route.workloadGrant.Subject {
		return Authorization{}, ErrForbidden
	}
	if (route.Name == databaseRegistrationRoute || route.Name == environmentWithdrawalRoute || route.workloadGrant != nil) &&
		(actor.DirectAudience != "https://"+r.Host || !ids.IsValid(user, "usr")) {
		return Authorization{}, ErrUnauthorized
	}
	if actor.Level < rule.level {
		return Authorization{}, ErrStepUp
	}
	if route.registrationClaim {
		if err := p.authorizeRegistrationClaim(ctx, r, actor); err != nil {
			return Authorization{}, err
		}
	}
	if ctx.Err() != nil {
		return Authorization{}, ErrUnavailable
	}
	if rule.source == serviceDecision {
		if route.Backend == Catalog && route.Name == "AccountService_Create" {
			if _, err := readParent(route, r); err != nil {
				return Authorization{}, err
			}
		}
		return Authorization{target: target, outcome: decisionDeferred}, nil
	}
	id, err := rule.scopeID(route, r)
	if err != nil {
		return Authorization{}, err
	}
	object := rule.kind + ":" + id
	check := func(relation string) (bool, error) {
		allowed, err := authority.Check(ctx, actor, object, relation)
		if err != nil {
			return false, authorityFailure(err)
		}
		if ctx.Err() != nil {
			return false, ErrUnavailable
		}
		if !time.Now().Before(actor.ExpiresAt) {
			return false, ErrUnauthorized
		}
		return allowed, nil
	}
	allowed, err := check(rule.relation)
	if err != nil {
		return Authorization{}, err
	}
	if allowed {
		return Authorization{
			target: target, outcome: permissionConfirmed,
			grant: authorizationGrant{
				subjectID: actor.SubjectID, clientID: actor.ClientID, directAudience: actor.DirectAudience,
				accountID: actor.AccountID, level: actor.Level,
				resource: object, action: rule.relation, expiresAt: actor.ExpiresAt,
			},
		}, nil
	}
	if route.Backend == Catalog || route.Name == "importApplicationImage" {
		return Authorization{}, ErrForbidden
	}
	// Preserve Iori's visibility boundary for a denied or unknown target.
	if rule.visible != "" {
		visible, err := check(rule.visible)
		if err != nil {
			return Authorization{}, err
		}
		if visible {
			// A Kaname reader can ask Iori for the canonical outcome, but
			// only the service can establish whether this resource is really
			// registered. It repeats the action check with the original user
			// and returns 404 for an unconfirmed resource, 403 otherwise.
			// No gateway credentials or decision are passed to the service.
			switch rule.kind {
			case "iori_environment", "iori_application", "iori_config":
				return Authorization{target: target, outcome: visibilityOnly}, nil
			}
			return Authorization{}, ErrForbidden
		}
	}
	return Authorization{}, ErrNotFound
}

func authorityFailure(err error) error {
	if errors.Is(err, access.ErrUnauthenticated) {
		return ErrUnauthorized
	}
	return ErrUnavailable
}

func (rule permission) scopeID(route Route, r *http.Request) (string, error) {
	var id string
	switch rule.source {
	case pathObject:
		// Only Match can select an item route. For each item prefix the
		// fourth non-empty segment contains the target, before any action.
		fields := strings.SplitN(r.URL.Path, "/", 6)
		if len(fields) < 5 {
			return "", ErrInvalidRequest
		}
		id, _, _ = strings.Cut(fields[4], ":")
	case queryParent:
		param := map[string]string{"project": "projectId", "iori_application": "applicationId", "iori_environment": "environmentId"}[rule.kind]
		query, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(query[param]) != 1 {
			return "", ErrInvalidRequest
		}
		id = query.Get(param)
	case bodyParent:
		var err error
		id, err = readParent(route, r)
		if err != nil {
			return "", err
		}
	default:
		return "", ErrForbidden
	}
	if !scopeID.MatchString(id) || rule.kind == "iori_application" && !parentApplication.MatchString(id) || rule.kind == "iori_environment" && !parentEnvironment.MatchString(id) {
		return "", ErrInvalidRequest
	}
	return id, nil
}

// The same bytes reach the upstream. Only create requests with a parent in the
// body are buffered. Never log, cache or forward a decoded copy of the body.
func readParent(route Route, r *http.Request) (string, error) {
	const limit = 256 << 10
	if r.Body == nil || r.ContentLength > limit || r.URL.RawQuery != "" || len(r.Header.Values("Content-Encoding")) > 0 {
		return "", ErrInvalidRequest
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	_ = r.Body.Close()
	if err != nil || len(raw) > limit {
		return "", ErrInvalidRequest
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	var msg proto.Message
	switch route.Name {
	case "ApplicationService_Create":
		msg = &ioriv1.CreateApplicationRequest{}
	case "EnvironmentService_Create":
		msg = &ioriv1.CreateEnvironmentRequest{}
	case "SecretService_Create", "ConfigService_Create":
		msg = &ioriv1.CreateVaultItemRequest{}
	case "ProjectService_Create":
		msg = &iamv1.CreateProjectRequest{}
	case "AccountService_Create":
		msg = &iamv1.CreateAccountRequest{}
	case "MembershipService_Create":
		msg = &iamv1.CreateMembershipRequest{}
	case "ServiceAccountService_Create":
		msg = &iamv1.CreateServiceAccountRequest{}
	case "ChildRegistrationService_Register":
		msg = &iamv1.RegisterChildRequest{}
	case "EnvironmentService_PrepareDeletion":
		msg = &ioriv1.PrepareEnvironmentDeletionInput{}
	case "EnvironmentService_CompleteDeletion":
		msg = &ioriv1.CompleteEnvironmentDeletionInput{}
	default:
		return "", ErrForbidden
	}
	if route.Backend == Iori && wirejson.Validate(raw, msg.ProtoReflect().Descriptor()) != nil {
		return "", ErrInvalidRequest
	}
	if (protojson.UnmarshalOptions{RecursionLimit: 32}).Unmarshal(raw, msg) != nil {
		return "", ErrInvalidRequest
	}
	switch req := msg.(type) {
	case *ioriv1.CreateApplicationRequest:
		return req.GetProjectId(), nil
	case *ioriv1.CreateEnvironmentRequest:
		return req.GetApplicationId(), nil
	case *ioriv1.PrepareEnvironmentDeletionInput:
		return req.GetApplicationId(), nil
	case *ioriv1.CompleteEnvironmentDeletionInput:
		return req.GetApplicationId(), nil
	case *ioriv1.CreateVaultItemRequest:
		return req.GetEnvironmentId(), nil
	case *iamv1.CreateProjectRequest:
		return req.GetAccountId(), nil
	case *iamv1.CreateAccountRequest:
		// Kaname derives the owner from the human session.
		if !ioriclient.ValidKanameAccountCreate(req.GetName()) || !proto.Equal(req, &iamv1.CreateAccountRequest{Name: req.GetName()}) {
			return "", ErrInvalidRequest
		}
		return "", nil
	case *iamv1.CreateMembershipRequest:
		// Supplying a project and role here creates a broad Kaname binding.
		// Iori grants are separate operations with explicit resource targets.
		if !ioriclient.ValidKanameMembershipInvite(req.GetAccountId(), req.GetEmail()) || !proto.Equal(req, &iamv1.CreateMembershipRequest{AccountId: req.GetAccountId(), Email: req.GetEmail()}) {
			return "", ErrInvalidRequest
		}
		return req.GetAccountId(), nil
	case *iamv1.CreateServiceAccountRequest:
		return req.GetAccountId(), nil
	case *iamv1.RegisterChildRequest:
		return req.GetProjectId(), nil
	default:
		return "", ErrForbidden
	}
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"net/http"
	"regexp"
	"strings"

	metrics "github.com/PRO-Robotech/iori/internal/appmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

// Hosts contains the public HTTP authorities, including port 9096 for Kaname.
type Hosts struct {
	Primary, Registration, Vault, Kaname string
}

type Backend string

const (
	Iori    Backend = "iori"
	Login   Backend = "login"
	Issuer  Backend = "issuer"
	Catalog Backend = "catalog"
)

type Route struct {
	Backend   Backend
	Protected bool
	Name      string

	registrationClaim bool
	workloadGrant     *ioriclient.WorkloadGrantLookup
	metrics           metrics.Query
}

// Match selects an allowlisted route by its public authority, method and path.
func Match(hosts Hosts, r *http.Request) (Route, bool) {
	if r.Host == "" || r.URL.RawPath != "" || r.URL.Opaque != "" {
		return Route{}, false
	}
	switch r.Host {
	case hosts.Primary:
		return matchGroups(r, ioriAPI, cliLogin, revisionPortal)
	case hosts.Registration, hosts.Vault:
		return matchGroups(r, cliLogin)
	case hosts.Kaname:
		if strings.HasSuffix(r.Host, ":9096") {
			return matchGroups(r, kanameLogin, kanameIssuer, kanameCatalog)
		}
	}
	return Route{}, false
}

type routeGroup struct {
	backend   Backend
	protected bool
	rules     []routeRule
}

type routeRule struct {
	method  string
	name    string
	path    string
	pattern *regexp.Regexp
}

func exact(method, path, name string) routeRule {
	return routeRule{method: method, name: name, path: path}
}

func pattern(method, path, name string) routeRule {
	return routeRule{method: method, name: name, pattern: regexp.MustCompile("^" + path + "$")}
}

func matchGroups(r *http.Request, groups ...routeGroup) (Route, bool) {
	for _, group := range groups {
		for _, rule := range group.rules {
			if rule.method != r.Method {
				continue
			}
			if (rule.pattern == nil && rule.path == r.URL.Path) || (rule.pattern != nil && rule.pattern.MatchString(r.URL.Path)) {
				return Route{Backend: group.backend, Protected: group.protected, Name: rule.name}, true
			}
		}
	}
	return Route{}, false
}

const (
	applicationMetricsRoute = "ApplicationMetrics_Read"
	resourceIDSuffix        = `[0-9a-hjkmnp-tv-z]{17}`
	positiveRevision        = `[1-9][0-9]{0,18}`
	// The last character has four data bits and two zero padding bits.
	loginSessionToken = `[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]`

	applications = "/iori/v1/applications"
	application  = applications + "/iap-" + resourceIDSuffix
	imageImport  = "/pipeline/v1/applications/iap-" + resourceIDSuffix + ":importImage"
	environments = "/iori/v1/environments"
	environment  = environments + "/ien-" + resourceIDSuffix
	secrets      = "/iori/v1/secrets"
	secret       = secrets + "/ise-" + resourceIDSuffix
	configs      = "/iori/v1/configs"
	config       = configs + "/icf-" + resourceIDSuffix
	ioriOp       = "/operations/ior" + resourceIDSuffix

	cliSessions = "/cli/v1/sessions"
	cliSession  = cliSessions + "/" + loginSessionToken
	revision    = "/environments/ien-" + resourceIDSuffix + "/revisions/" + positiveRevision

	kanameAuth      = "/iam/v1/auth/"
	serviceAccounts = "/iam/v1/serviceAccounts"
	serviceAccount  = serviceAccounts + "/sva" + resourceIDSuffix
	accessBindings  = "/iam/v1/accessBindings"
	accessBinding   = accessBindings + "/acb" + resourceIDSuffix
	kanameOp        = "/operations/iop" + resourceIDSuffix

	databaseRegistrationRoute   = "ChildRegistrationService_GetIoriDatabaseRegistration"
	databaseRegistrationPrefix  = "/iam/v1/childRegistrations/iori/database/"
	environmentWithdrawalRoute  = "ChildRegistrationService_WithdrawIoriEnvironment"
	environmentWithdrawalPrefix = "/iam/v1/childRegistrations/iori/environments/"
)

// The Iori API is published on the primary host. The shared operations have
// their own base path, as specified in x-shared-operation-service in OpenAPI.
var ioriAPI = routeGroup{backend: Iori, protected: true, rules: []routeRule{
	pattern(http.MethodPost, imageImport, "importApplicationImage"),
	exact(http.MethodGet, applications, "ApplicationService_List"),
	exact(http.MethodPost, applications, "ApplicationService_Create"),
	pattern(http.MethodGet, application, "ApplicationService_Get"),
	pattern(http.MethodPost, application+":confirmRegistration", "ApplicationService_ConfirmRegistration"),
	pattern(http.MethodPost, application+":enrollWorkloadIdentity", "ApplicationService_EnrollWorkloadIdentity"),
	pattern(http.MethodPost, "/iori/v1/reservations/ior"+resourceIDSuffix+":recoverRegistration", registrationRecoveryRoute),

	exact(http.MethodGet, environments, "EnvironmentService_List"),
	exact(http.MethodPost, environments, "EnvironmentService_Create"),
	pattern(http.MethodGet, environment, "EnvironmentService_Get"),
	pattern(http.MethodDelete, environment, "EnvironmentService_Delete"),
	pattern(http.MethodPost, environment+":prepareDeletion", "EnvironmentService_PrepareDeletion"),
	pattern(http.MethodPost, environment+":completeDeletion", "EnvironmentService_CompleteDeletion"),
	pattern(http.MethodPost, environment+":confirmRegistration", "EnvironmentService_ConfirmRegistration"),
	pattern(http.MethodGet, environment+"/databaseMigration", "EnvironmentService_PreviewDatabaseMigration"),
	pattern(http.MethodPost, environment+"/databaseMigration:approve", "EnvironmentService_ApproveDatabaseMigration"),
	pattern(http.MethodPost, environment+":validateSpec", "EnvironmentService_ValidateSpec"),
	pattern(http.MethodPost, environment+":replaceSpec", "EnvironmentService_ReplaceSpec"),
	pattern(http.MethodGet, environment+"/specRevisions", "EnvironmentService_ListSpecRevisions"),
	pattern(http.MethodGet, environment+"/specRevisions/"+positiveRevision, "EnvironmentService_GetSpecRevision"),
	pattern(http.MethodGet, environment+"/status", "EnvironmentService_GetRevisionStatus"),
	pattern(http.MethodGet, environment+"/metrics", applicationMetricsRoute),
	pattern(http.MethodGet, environment+"/resources", "WorkloadUsage_Read"),
	pattern(http.MethodGet, environment+"/ingressLogs", "IngressLogs_Read"),
	pattern(http.MethodGet, environment+"/buildLogs", "BuildLogs_Read"),
	pattern(http.MethodGet, environment+"/applicationLogs", "ApplicationLogs_Read"),
	pattern(http.MethodGet, environment+"/databaseLogs", "DatabaseLogs_Read"),
	pattern(http.MethodGet, environment+"/databaseRequests/[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?/status", "DatabaseOrderStatus_Read"),
	pattern(http.MethodGet, environment+"/databaseRequests/[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?/metrics", "DatabaseMetrics_Read"),
	pattern(http.MethodGet, environment+"/auditEvents", "EnvironmentService_ListAuditEvents"),
	pattern(http.MethodGet, environment+"/controllerAssignment", "EnvironmentService_GetControllerAssignment"),
	pattern(http.MethodPost, environment+":assignController", "EnvironmentService_AssignController"),

	exact(http.MethodGet, secrets, "SecretService_List"),
	exact(http.MethodPost, secrets, "SecretService_Create"),
	pattern(http.MethodGet, secret, "SecretService_Get"),
	pattern(http.MethodPatch, secret, "SecretService_Update"),
	pattern(http.MethodDelete, secret, "SecretService_Delete"),
	pattern(http.MethodPost, secret+":confirmRegistration", "SecretService_ConfirmRegistration"),
	pattern(http.MethodPost, secret+":readValue", "SecretService_ReadValue"),

	exact(http.MethodGet, configs, "ConfigService_List"),
	exact(http.MethodPost, configs, "ConfigService_Create"),
	pattern(http.MethodGet, config, "ConfigService_Get"),
	pattern(http.MethodPatch, config, "ConfigService_Update"),
	pattern(http.MethodDelete, config, "ConfigService_Delete"),
	pattern(http.MethodPost, config+":confirmRegistration", "ConfigService_ConfirmRegistration"),

	pattern(http.MethodGet, ioriOp, "OperationService_Get"),
	pattern(http.MethodPost, ioriOp+":cancel", "OperationService_Cancel"),
}}

var cliLogin = routeGroup{backend: Iori, rules: []routeRule{
	exact(http.MethodPost, cliSessions, "CLILogin_CreateSession"),
	pattern(http.MethodGet, cliSession, "CLILogin_ViewSession"),
	pattern(http.MethodPost, cliSession+":approve", "CLILogin_ApproveSession"),
	pattern(http.MethodPost, cliSession+":redeem", "CLILogin_RedeemSession"),
	exact(http.MethodGet, "/cli/v1/oauth/callback", "CLILogin_OAuthCallback"),
}}

// The revision portal performs its own browser ceremony on the primary host.
var revisionPortal = routeGroup{backend: Iori, rules: []routeRule{
	exact(http.MethodGet, "/assets/revision.js", "RevisionPortal_Script"),
	pattern(http.MethodGet, revision, "RevisionPortal_View"),
	pattern(http.MethodPost, revision, "RevisionPortal_StartSignIn"),
	pattern(http.MethodGet, revision+"/status", "RevisionPortal_Status"),
}}

// Static pages and scripts in auth-edge.yaml are served inline by Envoy.
var kanameLogin = routeGroup{backend: Login, rules: []routeRule{
	exact(http.MethodGet, kanameAuth+"csrf", "KanameLogin_CSRF"),
	exact(http.MethodPost, kanameAuth+"register", "KanameLogin_Register"),
	exact(http.MethodPost, kanameAuth+"login", "KanameLogin_Login"),
	exact(http.MethodPost, kanameAuth+"verify-email", "KanameLogin_VerifyEmail"),
	exact(http.MethodPost, kanameAuth+"verify-email/confirm", "KanameLogin_ConfirmEmail"),
	exact(http.MethodPost, kanameAuth+"recovery", "KanameLogin_Recovery"),
	exact(http.MethodPost, kanameAuth+"recovery/complete", "KanameLogin_CompleteRecovery"),
	exact(http.MethodPost, kanameAuth+"logout", "KanameLogin_Logout"),
	exact(http.MethodGet, kanameAuth+"second-factor", "KanameLogin_GetSecondFactor"),
	exact(http.MethodPost, kanameAuth+"second-factor/enroll", "KanameLogin_EnrollSecondFactor"),
	exact(http.MethodPost, kanameAuth+"second-factor/confirm", "KanameLogin_ConfirmSecondFactor"),
	exact(http.MethodPost, kanameAuth+"step-up", "KanameLogin_StepUp"),
}}

var kanameIssuer = routeGroup{backend: Issuer, rules: []routeRule{
	exact(http.MethodGet, "/.well-known/oauth-authorization-server", "KanameIssuer_Discovery"),
	exact(http.MethodGet, "/iam/v1/authorize", "KanameIssuer_Authorize"),
	exact(http.MethodPost, "/iam/v1/token", "KanameIssuer_Token"),
}}

var kanameCatalog = routeGroup{backend: Catalog, protected: true, rules: []routeRule{
	exact(http.MethodGet, "/iam/v1/me", "AuthorizeService_WhoAmI"),
	exact(http.MethodGet, "/iam/v1/projects", "KanameCatalog_ListProjects"),
	pattern(http.MethodGet, projectGrantsPrefix+"prj"+resourceIDSuffix+projectGrantsSuffix, projectGrantsRoute),
	exact(http.MethodPost, "/iam/v1/projects", "ProjectService_Create"),
	exact(http.MethodPost, "/iam/v1/accounts", "AccountService_Create"),
	pattern(http.MethodGet, "/iam/v1/accounts/acc"+resourceIDSuffix+"/memberships", teamMemberRoute),
	exact(http.MethodPost, "/iam/v1/memberships", "MembershipService_Create"),
	exact(http.MethodPost, "/iam/v1/childRegistrations:register", "ChildRegistrationService_Register"),
	pattern(http.MethodGet, databaseRegistrationPrefix+`db-[0-9a-f]{64}`, databaseRegistrationRoute),
	pattern(http.MethodPost, environmentWithdrawalPrefix+"ien-"+resourceIDSuffix+":withdraw", environmentWithdrawalRoute),
	exact(http.MethodPost, serviceAccounts, "ServiceAccountService_Create"),
	pattern(http.MethodGet, serviceAccount, "ServiceAccountService_Get"),
	pattern(http.MethodGet, serviceAccount+"/keys", "SAKeyService_List"),
	pattern(http.MethodPost, serviceAccount+"/keys", "SAKeyService_Issue"),
	pattern(http.MethodGet, kanameOp, "OperationService_Get"),
	pattern(http.MethodGet, accessBinding, "AccessBindingService_Get"),
	exact(http.MethodPost, accessBindings, "AccessBindingService_Create"),
	pattern(http.MethodPost, accessBinding+":revoke", "AccessBindingService_Revoke"),
}}

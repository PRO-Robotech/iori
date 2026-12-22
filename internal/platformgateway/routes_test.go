// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

var routeTestHosts = Hosts{
	Primary:      "iori.example.test",
	Registration: "registration.example.test",
	Vault:        "vault.example.test",
	Kaname:       "kaname.example.test:9096",
}

const (
	routeTestApplication = "iap-00000000000000001"
	routeTestEnvironment = "ien-00000000000000002"
	routeTestSecret      = "ise-00000000000000003"
	routeTestConfig      = "icf-00000000000000004"
	routeTestIoriOp      = "ior00000000000000005"
	routeTestKanameOp    = "iop00000000000000006"
	routeTestSA          = "sva00000000000000007"
	routeTestBinding     = "acb00000000000000008"
)

func TestCLILoginRoutesOnAllIoriHosts(t *testing.T) {
	browser := "/cli/v1/sessions/" + strings.Repeat("A", 43)
	for _, host := range []string{routeTestHosts.Primary, routeTestHosts.Registration, routeTestHosts.Vault} {
		for _, test := range []struct{ method, path, name string }{
			{http.MethodPost, "/cli/v1/sessions", "CLILogin_CreateSession"},
			{http.MethodGet, browser, "CLILogin_ViewSession"},
			{http.MethodPost, browser + ":approve", "CLILogin_ApproveSession"},
			{http.MethodPost, browser + ":redeem", "CLILogin_RedeemSession"},
			{http.MethodGet, "/cli/v1/oauth/callback?state=s&code=c", "CLILogin_OAuthCallback"},
		} {
			assertMatchedRoute(t, host, test.method, test.path, Route{Backend: Iori, Name: test.name})
		}
	}
}

func TestRevisionPortalRoutesOnPrimaryHost(t *testing.T) {
	page := "/environments/" + routeTestEnvironment + "/revisions/7"
	for _, test := range []struct{ method, path, name string }{
		{http.MethodGet, "/console", "Console_View"},
		{http.MethodPost, "/console", "Console_StartSignIn"},
		{http.MethodGet, "/assets/console.js", "Console_Script"},
		{http.MethodGet, "/assets/console.css", "Console_Style"},
		{http.MethodGet, "/console/projects/project-1", "Console_View"},
		{http.MethodPost, "/console/projects/project-1", "Console_StartSignIn"},
		{http.MethodGet, "/console/projects/project-1/catalog", "Console_Catalog"},
		{http.MethodGet, "/console/applications/" + routeTestApplication + "/catalog", "Console_Catalog"},
		{http.MethodGet, "/console/environments/" + routeTestEnvironment + "/catalog", "Console_Catalog"},
		{http.MethodGet, "/assets/revision.js", "RevisionPortal_Script"},
		{http.MethodGet, page, "RevisionPortal_View"},
		{http.MethodPost, page, "RevisionPortal_StartSignIn"},
		{http.MethodGet, page + "/status", "RevisionPortal_Status"},
	} {
		want := Route{Backend: Iori, Name: test.name, browserPageToken: test.name == "Console_Catalog"}
		assertMatchedRoute(t, routeTestHosts.Primary, test.method, test.path, want)
		assertUnmatchedRoute(t, routeTestHosts.Registration, test.method, test.path)
		assertUnmatchedRoute(t, routeTestHosts.Vault, test.method, test.path)
		assertUnmatchedRoute(t, routeTestHosts.Kaname, test.method, test.path)
	}
}

func TestUnpublishedRoutes(t *testing.T) {
	primary, registration, vault, kaname := routeTestHosts.Primary, routeTestHosts.Registration, routeTestHosts.Vault, routeTestHosts.Kaname
	app := "/iori/v1/applications/" + routeTestApplication
	env := "/iori/v1/environments/" + routeTestEnvironment
	serviceAccount := "/iam/v1/serviceAccounts/" + routeTestSA
	for _, test := range []struct{ host, method, path string }{
		{"wrong.example.test", http.MethodGet, "/iori/v1/applications"},
		{"", http.MethodGet, "/iori/v1/applications"},
		{"kaname.example.test", http.MethodGet, "/iam/v1/me"},
		{"kaname.example.test:443", http.MethodGet, "/iam/v1/me"},
		{"kaname.example.test:09096", http.MethodGet, "/iam/v1/me"},
		{"kaname.example.test", http.MethodPost, "/iam/v1/projects"},
		{"kaname.example.test:443", http.MethodPost, "/iam/v1/projects"},
		{primary, http.MethodGet, "/"},
		{primary, http.MethodGet, "/healthz"},
		{primary, http.MethodGet, "/iori/v1/controllerTargets"},
		{primary, http.MethodPost, "/kacho.cloud.iori.v1.InternalControllerService/ReportStatus"},
		{primary, http.MethodGet, "/iori/v1/environments/"},
		{primary, http.MethodHead, "/iori/v1/applications"},
		{primary, http.MethodOptions, "/iori/v1/applications"},
		{primary, http.MethodPatch, app},
		{primary, http.MethodGet, app + ":confirmRegistration"},
		{primary, http.MethodGet, app + "/child"},
		{primary, http.MethodGet, "/iori/v1/applications/" + routeTestEnvironment},
		{primary, http.MethodGet, env + "/specRevisions/0"},
		{primary, http.MethodGet, env + "/specRevisions/07"},
		{primary, http.MethodGet, env + "/auditEvents/1"},
		{primary, http.MethodPost, "/iori/v1/configs/" + routeTestConfig + ":readValue"},
		{primary, http.MethodGet, "/iori/v1/secrets/" + routeTestConfig},
		{primary, http.MethodGet, "/operations/" + routeTestKanameOp},
		{primary, http.MethodPost, "/operations/" + routeTestIoriOp},
		{primary, http.MethodGet, "/operations/" + routeTestIoriOp + ":cancel"},
		{primary, http.MethodGet, "/iori/v1/operations/" + routeTestIoriOp},
		{primary, http.MethodGet, "/iori/v1/%61pplications"},
		{primary, http.MethodGet, "/iori/v1%2Fapplications"},
		{primary, http.MethodGet, "/iori/v1/environments/../applications"},
		{primary, http.MethodGet, "/iori/v1//applications"},
		{primary, http.MethodGet, "/cli/v1"},
		{primary, http.MethodGet, "/cli/v1/sessions"},
		{primary, http.MethodPost, "/cli/v1/oauth/callback"},
		{primary, http.MethodGet, "/cli/v1/sessions/" + strings.Repeat("B", 43)},
		{primary, http.MethodPost, "/cli/v1/sessions/" + strings.Repeat("A", 43) + ":approve:redeem"},
		{primary, http.MethodGet, "/environments/" + routeTestEnvironment + "/revisions/0"},
		{primary, http.MethodGet, "/environments/" + routeTestEnvironment + "/revisions/9223372036854775808"},
		{primary, http.MethodGet, "/console/"},
		{primary, http.MethodPost, "/assets/console.js"},
		{primary, http.MethodGet, "/console/catalog"},
		{primary, http.MethodGet, "/console/projects/../catalog"},
		{primary, http.MethodGet, "/console/projects/proj%2Fextra/catalog"},
		{primary, http.MethodPost, "/console/projects/proj/catalog"},
		{primary, http.MethodGet, "/console/projects/proj?account=another"},
		{primary, http.MethodGet, "/console/projects/proj/catalog?pageToken=external"},
		{primary, http.MethodGet, "/console/applications/" + routeTestEnvironment},
		{primary, http.MethodGet, "/console/environments/" + routeTestApplication},
		{primary, http.MethodGet, "/console/environments/" + routeTestEnvironment + "/secrets"},
		{primary, http.MethodGet, "/console/operations/" + routeTestIoriOp},
		{primary, http.MethodPost, "/environments/" + routeTestEnvironment + "/revisions/7/status"},
		{registration, http.MethodGet, "/iori/v1/applications"},
		{registration, http.MethodPost, "/operations/" + routeTestIoriOp + ":cancel"},
		{vault, http.MethodGet, "/iori/v1/secrets/" + routeTestSecret},
		{vault, http.MethodGet, "/operations/" + routeTestIoriOp},
		{kaname, http.MethodGet, "/login"},
		{kaname, http.MethodGet, "/registration"},
		{kaname, http.MethodGet, "/verification"},
		{kaname, http.MethodGet, "/kaname-auth.js"},
		{kaname, http.MethodGet, "/iam/v1/token"},
		{kaname, http.MethodPost, "/iam/v1/authorize"},
		{kaname, http.MethodGet, "/iam/v1/auth/recovery"},
		{kaname, http.MethodGet, "/iam/v1/auth/recovery/complete"},
		{kaname, http.MethodPost, "/iam/v1/auth/recovery/complete/"},
		{kaname, http.MethodGet, "/iam/v1/auth/login"},
		{kaname, http.MethodPost, "/iam/v1/auth/csrf"},
		{kaname, http.MethodGet, "/iam/v1/memberships"},
		{kaname, http.MethodGet, "/iam/v1/me/memberships"},
		{kaname, http.MethodGet, "/iam/v1/accounts"},
		{kaname, http.MethodGet, "/iam/v1/accounts/acc1/memberships"},
		{kaname, http.MethodPost, "/iam/v1/accounts/acc00000000000000001/memberships"},
		{kaname, http.MethodPost, "/iam/v1/projects/"},
		{kaname, http.MethodPost, "/iam/v1/%70rojects"},
		{kaname, http.MethodPost, "/iam/v1/projects:register"},
		{kaname, http.MethodPost, "/iam/v1/projects/prj00000000000000001"},
		{kaname, http.MethodGet, "/iam/v1/projects/prj00000000000000001"},
		{kaname, http.MethodPatch, "/iam/v1/projects/prj00000000000000001"},
		{kaname, http.MethodDelete, "/iam/v1/projects/prj00000000000000001"},
		{kaname, http.MethodGet, "/iam/v1/accessBindings"},
		{kaname, http.MethodGet, "/iam/v1/accessBindings/" + routeTestSA},
		{kaname, http.MethodPost, "/iam/v1/accessBindings/" + routeTestBinding},
		{kaname, http.MethodGet, "/iam/v1/serviceAccounts"},
		{kaname, http.MethodPost, serviceAccount + ":disable"},
		{kaname, http.MethodDelete, serviceAccount + "/keys/soc00000000000000001"},
		{kaname, http.MethodGet, "/operations/" + routeTestIoriOp},
		{kaname, http.MethodPost, "/operations/" + routeTestKanameOp + ":cancel"},
		{kaname, http.MethodPost, "/internal/tokens/introspect"},
		{kaname, http.MethodPost, "/iam/v1/authorize:check"},
		{kaname, http.MethodPost, "/iam/v1/internal/iam:check"},
		{kaname, http.MethodGet, "/iam/v1/internal/operations"},
		{kaname, http.MethodPost, "/cli/v1/sessions"},
		{kaname, http.MethodGet, "/iori/v1/applications"},
	} {
		assertUnmatchedRoute(t, test.host, test.method, test.path)
	}
}

func assertMatchedRoute(t *testing.T, host, method, path string, want Route) {
	t.Helper()
	request := httptest.NewRequest(method, path, nil)
	request.Host = host
	got, ok := Match(routeTestHosts, request)
	if !ok || got != want {
		t.Errorf("%s %s on %s matched=%t, route=%+v, want %+v", method, path, host, ok, got, want)
	}
}

func assertUnmatchedRoute(t *testing.T, host, method, path string) {
	t.Helper()
	request := httptest.NewRequest(method, path, nil)
	request.Host = host
	if route, ok := Match(routeTestHosts, request); ok {
		t.Errorf("%s %s on %s matched %+v", method, path, host, route)
	}
}

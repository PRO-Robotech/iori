// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"

	authzv1 "github.com/PRO-Robotech/corelib/api/corelib/authz/v1"
	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"go.yaml.in/yaml/v3"
	httpannotations "google.golang.org/genproto/googleapis/api/annotations"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestIoriRoutesFollowPublishedOpenAPI(t *testing.T) {
	data, err := os.ReadFile("../../docs/product/production/openapi-v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Servers []struct {
			URL string `yaml:"url"`
		} `yaml:"servers"`
		Paths map[string]map[string]struct {
			OperationID string `yaml:"operationId"`
		} `yaml:"paths"`
		Operations struct {
			Service string `yaml:"service"`
			Base    string `yaml:"publicBasePath"`
			Public  []struct {
				Method string `yaml:"method"`
				Path   string `yaml:"path"`
				RPC    string `yaml:"rpc"`
			} `yaml:"public"`
		} `yaml:"x-shared-operation-service"`
	}
	if err := yaml.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	if len(document.Servers) != 1 || document.Servers[0].URL != "/iori/v1" {
		t.Fatalf("unexpected Iori API servers %+v", document.Servers)
	}
	if document.Operations.Service != "corelib.operation.OperationService" || document.Operations.Base != "/" {
		t.Fatalf("unexpected operation service contract %+v", document.Operations)
	}
	seen := make(map[string]bool)
	assertOperation := func(method, path, name string) {
		t.Helper()
		if name == "" || seen[name] {
			t.Errorf("%s %s has an empty or duplicate operation name %q", method, path, name)
		}
		seen[name] = true
		requestPath := ioriPathExample(path)
		assertMatchedRoute(t, routeTestHosts.Primary, method, requestPath, Route{Backend: Iori, Protected: true, Name: name})
		assertUnmatchedRoute(t, routeTestHosts.Registration, method, requestPath)
		assertUnmatchedRoute(t, routeTestHosts.Vault, method, requestPath)
		assertUnmatchedRoute(t, routeTestHosts.Kaname, method, requestPath)
	}
	for path, methods := range document.Paths {
		for method, operation := range methods {
			assertOperation(strings.ToUpper(method), document.Servers[0].URL+path, operation.OperationID)
		}
	}
	for _, operation := range document.Operations.Public {
		assertOperation(operation.Method, operation.Path, "OperationService_"+operation.RPC)
	}
	pipeline, err := os.ReadFile("../../docs/product/production/image-import-openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Paths map[string]map[string]struct {
			Name   string `yaml:"operationId"`
			Action string `yaml:"x-kaname-action"`
			Target string `yaml:"x-kaname-target"`
		} `yaml:"paths"`
	}
	if err := yaml.Unmarshal(pipeline, &spec); err != nil {
		t.Fatal(err)
	}
	for path, methods := range spec.Paths {
		for method, op := range methods {
			assertOperation(strings.ToUpper(method), path, op.Name)
			rule := primaryPermissions[op.Name]
			if rule.level != 2 || rule.source != pathObject || op.Target != rule.kind+":{app}" || op.Action != rule.relation {
				t.Errorf("pipeline permission differs from contract on %s", path)
			}
		}
	}
	for _, rule := range ioriAPI.rules {
		if !seen[rule.name] {
			t.Errorf("Iori route %q is absent from the OpenAPI", rule.name)
		}
	}
	if len(seen) != len(ioriAPI.rules) {
		t.Errorf("OpenAPI has %d operations, matcher has %d protected Iori rules", len(seen), len(ioriAPI.rules))
	}
}

func TestIoriRoutesFollowProtobufHTTPBindings(t *testing.T) {
	count := 0
	for _, file := range []protoreflect.FileDescriptor{
		ioriv1.File_kacho_cloud_iori_v1_iori_service_proto,
		operation.File_corelib_operation_operation_service_proto,
	} {
		services := file.Services()
		for i := 0; i < services.Len(); i++ {
			service := services.Get(i)
			methods := service.Methods()
			for j := 0; j < methods.Len(); j++ {
				method := methods.Get(j)
				options := method.Options()
				if !proto.HasExtension(options, httpannotations.E_Http) {
					continue
				}
				rule := proto.GetExtension(options, httpannotations.E_Http).(*httpannotations.HttpRule)
				if len(rule.GetAdditionalBindings()) != 0 {
					t.Fatalf("%s defines additional HTTP bindings", method.FullName())
				}
				verb, path := httpBinding(t, rule)
				want := Route{Backend: Iori, Protected: true, Name: string(service.Name()) + "_" + string(method.Name())}
				assertMatchedRoute(t, routeTestHosts.Primary, verb, ioriPathExample(path), want)
				count++
			}
		}
	}
	if count != 38 {
		t.Errorf("checked %d bindings, want 36 Iori and 2 shared operation bindings", count)
	}
}

func TestKanamePublishedRoutes(t *testing.T) {
	remaining := make(map[string]routeRule)
	for _, group := range []routeGroup{kanameLogin, kanameIssuer, kanameCatalog} {
		for _, rule := range group.rules {
			if _, exists := remaining[rule.name]; exists {
				t.Errorf("duplicate Kaname route %q", rule.name)
			}
			remaining[rule.name] = rule
		}
	}

	examples := strings.NewReplacer(
		"{account_id}", "acc00000000000000001",
		"{service_account_id}", routeTestSA,
		"{access_binding_id}", routeTestBinding,
		"{operation_id}", routeTestKanameOp,
		"{project_id}", projectGrantsTestID,
		"{source_id}", databaseTestSource,
		"{environment_id}", routeTestEnvironment,
	)
	patterns := strings.NewReplacer(
		"{account_id}", "acc"+resourceIDSuffix,
		"{service_account_id}", "sva"+resourceIDSuffix,
		"{access_binding_id}", "acb"+resourceIDSuffix,
		"{operation_id}", "iop"+resourceIDSuffix,
		"{project_id}", "prj"+resourceIDSuffix,
		"{source_id}", "db-[0-9a-f]{64}",
		"{environment_id}", "ien-"+resourceIDSuffix,
	)
	assertPublished := func(t *testing.T, method, template, name string, backend Backend) {
		t.Helper()
		path := examples.Replace(template)
		if strings.ContainsAny(path, "{}") {
			t.Errorf("%s %s has an unsupported path template for %s", method, template, name)
			return
		}
		wantPath, wantPattern := template, ""
		if path != template {
			wantPath, wantPattern = "", "^"+patterns.Replace(template)+"$"
		}

		rule, ok := remaining[name]
		delete(remaining, name)
		actualPattern := ""
		if rule.pattern != nil {
			actualPattern = rule.pattern.String()
		}
		if !ok || rule.method != method || rule.path != wantPath || actualPattern != wantPattern {
			t.Errorf("Kaname route %s has method %q, path %q, pattern %q; want %q, %q, %q from %s",
				name, rule.method, rule.path, actualPattern, method, wantPath, wantPattern, template)
		}

		assertMatchedRoute(t, routeTestHosts.Kaname, method, path, Route{Backend: backend, Protected: backend == Catalog, Name: name})
		assertUnmatchedRoute(t, routeTestHosts.Primary, method, path)
		assertUnmatchedRoute(t, routeTestHosts.Registration, method, path)
		assertUnmatchedRoute(t, routeTestHosts.Vault, method, path)
	}

	// The Gateway publishes this subset of the pinned native Kaname bindings.
	// The team-member projection keeps MembershipService.List's HTTP binding.
	for _, entry := range []struct {
		rpc   protoreflect.FullName
		route string
	}{
		{rpc: "kaname.cloud.iam.v1.AuthorizeService.WhoAmI"},
		{rpc: "kaname.cloud.iam.v1.ProjectService.List", route: "KanameCatalog_ListProjects"},
		{rpc: "kaname.cloud.iam.v1.ProjectService.Create"},
		{rpc: "kaname.cloud.iam.v1.AccountService.Create"},
		{rpc: "kaname.cloud.iam.v1.MembershipService.List", route: teamMemberRoute},
		{rpc: "kaname.cloud.iam.v1.MembershipService.Create"},
		{rpc: "kaname.cloud.iam.v1.ChildRegistrationService.Register"},
		{rpc: "kaname.cloud.iam.v1.ServiceAccountService.Create"},
		{rpc: "kaname.cloud.iam.v1.ServiceAccountService.Get"},
		{rpc: "kaname.cloud.iam.v1.SAKeyService.List"},
		{rpc: "kaname.cloud.iam.v1.SAKeyService.Issue"},
		{rpc: "corelib.operation.OperationService.Get"},
		{rpc: "kaname.cloud.iam.v1.AccessBindingService.Get"},
		{rpc: "kaname.cloud.iam.v1.AccessBindingService.Create"},
		{rpc: "kaname.cloud.iam.v1.AccessBindingService.Revoke"},
	} {
		t.Run(string(entry.rpc), func(t *testing.T) {
			descriptor, err := protoregistry.GlobalFiles.FindDescriptorByName(entry.rpc)
			if err != nil {
				t.Fatal(err)
			}
			method, ok := descriptor.(protoreflect.MethodDescriptor)
			if !ok || !proto.HasExtension(method.Options(), httpannotations.E_Http) {
				t.Fatalf("%s has no google.api.http annotation", entry.rpc)
			}
			binding := proto.GetExtension(method.Options(), httpannotations.E_Http).(*httpannotations.HttpRule)
			if len(binding.GetAdditionalBindings()) != 0 {
				t.Fatalf("%s defines additional HTTP bindings", entry.rpc)
			}
			verb, path := httpBinding(t, binding)
			name := entry.route
			if name == "" {
				name = string(method.Parent().Name()) + "_" + string(method.Name())
			}
			assertPublished(t, verb, path, name, Catalog)
		})
	}

	for _, entry := range []struct {
		method, path, name string
		backend            Backend
	}{
		// Kaname's browser login uses dedicated HTTP handlers.
		{http.MethodGet, "/iam/v1/auth/csrf", "KanameLogin_CSRF", Login},
		{http.MethodPost, "/iam/v1/auth/register", "KanameLogin_Register", Login},
		{http.MethodPost, "/iam/v1/auth/login", "KanameLogin_Login", Login},
		{http.MethodPost, "/iam/v1/auth/verify-email", "KanameLogin_VerifyEmail", Login},
		{http.MethodPost, "/iam/v1/auth/verify-email/confirm", "KanameLogin_ConfirmEmail", Login},
		{http.MethodPost, "/iam/v1/auth/recovery", "KanameLogin_Recovery", Login},
		{http.MethodPost, "/iam/v1/auth/recovery/complete", "KanameLogin_CompleteRecovery", Login},
		{http.MethodPost, "/iam/v1/auth/logout", "KanameLogin_Logout", Login},
		{http.MethodGet, "/iam/v1/auth/second-factor", "KanameLogin_GetSecondFactor", Login},
		{http.MethodPost, "/iam/v1/auth/second-factor/enroll", "KanameLogin_EnrollSecondFactor", Login},
		{http.MethodPost, "/iam/v1/auth/second-factor/confirm", "KanameLogin_ConfirmSecondFactor", Login},
		{http.MethodPost, "/iam/v1/auth/step-up", "KanameLogin_StepUp", Login},

		// OAuth endpoints use the issuer's HTTP contracts.
		{http.MethodGet, "/.well-known/oauth-authorization-server", "KanameIssuer_Discovery", Issuer},
		{http.MethodGet, "/iam/v1/authorize", "KanameIssuer_Authorize", Issuer},
		{http.MethodPost, "/iam/v1/token", "KanameIssuer_Token", Issuer},

		// The project grants projection uses the upstream ListByScope RPC.
		// The other two extensions have Iori-specific registration contracts.
		{http.MethodGet, "/iam/v1/projects/{project_id}/ioriGrants", projectGrantsRoute, Catalog},
		{http.MethodGet, "/iam/v1/childRegistrations/iori/database/{source_id}", databaseRegistrationRoute, Catalog},
		{http.MethodPost, "/iam/v1/childRegistrations/iori/environments/{environment_id}:withdraw", environmentWithdrawalRoute, Catalog},
	} {
		assertPublished(t, entry.method, entry.path, entry.name, entry.backend)
	}
	for name := range remaining {
		t.Errorf("Kaname route %q is outside the public contract inventory", name)
	}
}

func TestProjectCreateFollowsKanameProtobufContract(t *testing.T) {
	method := iamv1.File_kaname_cloud_iam_v1_project_service_proto.Services().ByName("ProjectService").Methods().ByName("Create")
	if method.Input() != (&iamv1.CreateProjectRequest{}).ProtoReflect().Descriptor() ||
		method.Output() != (&operation.Operation{}).ProtoReflect().Descriptor() {
		t.Fatal("Kaname project create request or operation type changed")
	}
	options := method.Options()
	binding, _ := proto.GetExtension(options, httpannotations.E_Http).(*httpannotations.HttpRule)
	if binding.GetBody() != "*" {
		t.Fatalf("unexpected Kaname project create HTTP body mapping: %v", binding)
	}
	scope, _ := proto.GetExtension(options, authzv1.E_ScopeExtractor).(*authzv1.ScopeExtractor)
	rule := catalogPermissions["ProjectService_Create"]
	if rule.source != bodyParent || rule.kind != scope.GetObjectType() || scope.GetFromRequestField() != "account_id" ||
		scope.GetObjectTypeFromRequestField() != "" || rule.relation != proto.GetExtension(options, authzv1.E_RequiredRelation) ||
		strconv.Itoa(rule.level) != proto.GetExtension(options, authzv1.E_RequiredAcrMin) {
		t.Fatalf("gateway project create policy differs from Kaname: %+v", rule)
	}
}

func TestProjectGrantListUsesPinnedKanameScopeContract(t *testing.T) {
	method := iamv1.File_kaname_cloud_iam_v1_access_binding_service_proto.Services().ByName("AccessBindingService").Methods().ByName("ListByScope")
	options := method.Options()
	binding, _ := proto.GetExtension(options, httpannotations.E_Http).(*httpannotations.HttpRule)
	scope, _ := proto.GetExtension(options, authzv1.E_ScopeExtractor).(*authzv1.ScopeExtractor)
	if binding.GetGet() != bindingsByScopePath || method.Output() != (&iamv1.ListAccessBindingsResponse{}).ProtoReflect().Descriptor() ||
		scope.GetObjectType() != "project" || scope.GetFromRequestField() != "resource_id" ||
		scope.GetObjectTypeFromRequestField() != "resource_type" || proto.GetExtension(options, authzv1.E_RequiredRelation) != "viewer" ||
		strconv.Itoa(catalogPermissions[projectGrantsRoute].level) != proto.GetExtension(options, authzv1.E_RequiredAcrMin) {
		t.Fatalf("unexpected native project binding list contract: %v", method.FullName())
	}
	fields := method.Input().Fields()
	for _, name := range []string{"resourceType", "resourceId", "scopeType", "scopeId", "pageSize", "pageToken"} {
		if fields.ByJSONName(name) == nil {
			t.Errorf("Kaname scope list no longer accepts %q", name)
		}
	}
	assertUnmatchedRoute(t, routeTestHosts.Kaname, http.MethodGet, bindingsByScopePath)
}

func httpBinding(t *testing.T, rule *httpannotations.HttpRule) (string, string) {
	t.Helper()
	switch pattern := rule.GetPattern().(type) {
	case *httpannotations.HttpRule_Get:
		return http.MethodGet, pattern.Get
	case *httpannotations.HttpRule_Post:
		return http.MethodPost, pattern.Post
	case *httpannotations.HttpRule_Patch:
		return http.MethodPatch, pattern.Patch
	case *httpannotations.HttpRule_Delete:
		return http.MethodDelete, pattern.Delete
	default:
		t.Fatalf("unexpected HTTP binding pattern %T", rule.GetPattern())
		return "", ""
	}
}

func ioriPathExample(template string) string {
	item := routeTestSecret
	if strings.HasPrefix(template, "/iori/v1/configs/") {
		item = routeTestConfig
	}
	return strings.NewReplacer(
		"{app}", routeTestApplication,
		"{application_id}", routeTestApplication,
		"{environment_id}", routeTestEnvironment,
		"{request_id}", "primary",
		"{secret_id}", routeTestSecret,
		"{config_id}", routeTestConfig,
		"{item_id}", item,
		"{revision}", "7",
		"{operation_id}", routeTestIoriOp,
	).Replace(template)
}

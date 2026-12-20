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

func TestProjectCreateFollowsKanameProtobufContract(t *testing.T) {
	method := iamv1.File_kaname_cloud_iam_v1_project_service_proto.Services().ByName("ProjectService").Methods().ByName("Create")
	if method.Input() != (&iamv1.CreateProjectRequest{}).ProtoReflect().Descriptor() ||
		method.Output() != (&operation.Operation{}).ProtoReflect().Descriptor() {
		t.Fatal("Kaname project create request or operation type changed")
	}
	options := method.Options()
	binding, _ := proto.GetExtension(options, httpannotations.E_Http).(*httpannotations.HttpRule)
	if binding.GetPost() != "/iam/v1/projects" || binding.GetBody() != "*" || len(binding.GetAdditionalBindings()) != 0 {
		t.Fatalf("unexpected Kaname project create HTTP binding: %v", binding)
	}
	const routeName = "ProjectService_Create"
	assertMatchedRoute(t, routeTestHosts.Kaname, http.MethodPost, binding.GetPost(), Route{Backend: Catalog, Protected: true, Name: routeName})
	scope, _ := proto.GetExtension(options, authzv1.E_ScopeExtractor).(*authzv1.ScopeExtractor)
	rule := catalogPermissions[routeName]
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

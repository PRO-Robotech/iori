// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	apiv1 "github.com/PRO-Robotech/corelib/api/corelib/api/v1"
	authzv1 "github.com/PRO-Robotech/corelib/api/corelib/authz/v1"
	"go.yaml.in/yaml/v3"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
)

type openAPIOperation struct {
	ID         string `yaml:"operationId"`
	Method     string `yaml:"x-proto-rpc"`
	Permission string `yaml:"x-kaname-permission"`
	Response   string `yaml:"x-operation-response"`
	Case       string `yaml:"x-acceptance-case"`
}

func TestIoriOpenAPITracksProtoAndAcceptance(t *testing.T) {
	const dir = "../../../docs/product/production/"
	data, err := os.ReadFile(dir + "openapi-v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths   map[string]map[string]openAPIOperation `yaml:"paths"`
		Private []openAPIOperation                     `yaml:"x-private-grpc"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	quality, err := os.ReadFile(dir + "quality.md")
	if err != nil {
		t.Fatal(err)
	}
	methods := sourceMethods(t)
	seen := map[string]string{}
	public, mutations := 0, 0
	check := func(binding string, op openAPIOperation) {
		t.Helper()
		name := "/" + op.Method
		md, ok := methods[name]
		if !ok {
			t.Errorf("%s: unexpected or duplicate RPC %q", binding, name)
			return
		}
		delete(methods, name)
		opts := methodOptions(t, md)
		if got := descriptorEndpoint(opts); got != binding {
			t.Errorf("%s: binding %q, expected %q", name, binding, got)
		}
		if p := proto.GetExtension(opts, authzv1.E_Permission); op.Permission == "" || op.Permission != p {
			t.Errorf("%s: permission %q, expected %q", name, op.Permission, p)
		}
		response := ""
		if proto.HasExtension(opts, apiv1.E_Operation) {
			response = "kacho.cloud.iori.v1." + proto.GetExtension(opts, apiv1.E_Operation).(*apiv1.Operation).GetResponse()
			mutations++
		}
		if op.Response != response {
			t.Errorf("%s: operation response %q, expected %q", name, op.Response, response)
		}
		if prior, ok := seen[op.Case]; ok {
			t.Errorf("acceptance case %q shared by %s and %s", op.Case, prior, name)
		}
		seen[op.Case] = name
		row := fmt.Sprintf("| %s | %s", op.Case, "`"+strings.TrimPrefix(string(md.FullName()), "kacho.cloud.iori.v1.")+"`")
		if op.Case == "" || strings.Count(string(quality), row) != 1 {
			t.Errorf("%s: expected one matching acceptance row %q", name, row)
		}
	}
	httpOnly := map[string]string{
		"ApplicationMetrics_Read": "metrics", "WorkloadUsage_Read": "resources", "IngressLogs_Read": "ingressLogs", "BuildLogs_Read": "buildLogs",
		"ApplicationLogs_Read": "applicationLogs", "DatabaseLogs_Read": "databaseLogs",
		"DatabaseOrderStatus_Read": "databaseRequests/{request_id}/status",
		"DatabaseMetrics_Read":     "databaseRequests/{request_id}/metrics",
	}
	for path, ops := range doc.Paths {
		for verb, op := range ops {
			if op.Method == "" {
				leaf, known := httpOnly[op.ID]
				if !known || verb != "get" || path != "/environments/{environment_id}/"+leaf {
					t.Errorf("unexpected HTTP-only operation %s %s", verb, path)
				}
				delete(httpOnly, op.ID)
				continue
			}
			check(strings.ToUpper(verb)+" "+path, op)
			public++
		}
	}
	for _, op := range doc.Private {
		check("private-grpc", op)
	}
	for name := range methods {
		t.Errorf("RPC missing from OpenAPI: %s", name)
	}
	if public != 36 || len(doc.Private) != 5 || mutations != 19 || len(httpOnly) > 0 {
		t.Errorf("public=%d private=%d mutations=%d missing observability routes=%v", public, len(doc.Private), mutations, httpOnly)
	}
}

func TestOpenAPIWorkloadSuspension(t *testing.T) {
	type property struct {
		Type    string
		Enum    []string
		Minimum *int
		Default any
	}
	type schema struct {
		Properties  map[string]property
		Constraints []yaml.Node `yaml:"allOf"`
	}
	var api struct {
		Components struct{ Schemas map[string]schema }
	}
	data, err := os.ReadFile("../../../docs/product/production/openapi-v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(data, &api); err != nil {
		t.Fatal(err)
	}
	models := api.Components.Schemas
	for _, name := range []string{"WorkerComponent", "WebComponent"} {
		p := models[name].Properties
		flag := p["suspended"]
		if flag.Type != "boolean" || flag.Default != false || p["replicas"].Minimum == nil || *p["replicas"].Minimum != 1 {
			t.Errorf("%s must preserve the requested positive scale while stopped", name)
		}
	}
	if _, exists := models["JobComponent"].Properties["suspended"]; exists || slices.Contains(models["JobObservation"].Properties["state"].Enum, "suspended") {
		t.Fatal("Job execution cannot be stopped and resumed as a workload")
	}
	for _, name := range []string{"WorkerObservation", "WebObservation", "ComponentStatus", "RevisionStatus"} {
		s := models[name]
		if !slices.Contains(s.Properties["state"].Enum, "suspended") || len(s.Constraints) == 0 {
			t.Errorf("missing %s suspension constraints", name)
		}
	}
	if min := models["ComponentStatus"].Properties["requestedReplicas"].Minimum; min == nil || *min != 0 ||
		!slices.Contains(models["RevisionStatus"].Properties["result"].Enum, "suspended") {
		t.Fatal("a confirmed stop must be representable as a zero-scale terminal result")
	}
}

func TestDatabaseMetricsOpenAPIMatchesTypedHTTPOnlyContract(t *testing.T) {
	data, err := os.ReadFile("../../../docs/product/production/openapi-v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	type property struct {
		Enum       []string            `yaml:"enum"`
		MinItems   int                 `yaml:"minItems"`
		MaxItems   int                 `yaml:"maxItems"`
		Items      *property           `yaml:"items"`
		Properties map[string]property `yaml:"properties"`
	}
	var doc struct {
		Paths map[string]map[string]struct {
			HTTPOnly   bool     `yaml:"x-iori-http-only"`
			Permission string   `yaml:"x-kaname-permission"`
			Additional []string `yaml:"x-kaname-additional-permissions"`
			Parameters []struct {
				In       string
				Name     string
				Required bool
				Ref      string `yaml:"$ref"`
			}
		}
		Components struct{ Schemas map[string]property }
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	op := doc.Paths["/environments/{environment_id}/databaseRequests/{request_id}/metrics"]["get"]
	if !op.HTTPOnly || op.Permission != "iori.environments.getRevisionStatus" ||
		!slices.Equal(op.Additional, []string{"iori.environments.readEnvironment"}) || len(op.Parameters) != 4 ||
		op.Parameters[0].Ref != "#/components/parameters/environment_id" {
		t.Fatal("database permissions or public scope differ from the HTTP contract")
	}
	for i, name := range []string{"request_id", "start", "end"} {
		p := op.Parameters[i+1]
		if p.Name != name || !p.Required || i == 0 && p.In != "path" || i > 0 && p.In != "query" {
			t.Fatalf("parameter %s: %+v", name, p)
		}
	}
	set := doc.Components.Schemas["DatabaseMetrics"].Properties["series"]
	if set.Items == nil || set.MinItems != len(contract.Metrics()) || set.MaxItems != set.MinItems ||
		!slices.Equal(set.Items.Properties["metric"].Enum, contract.Metrics()) ||
		set.Items.Properties["samples"].MaxItems != contract.MaxSamples {
		t.Fatal("published PostgreSQL series or sample limits differ from the reader")
	}
}

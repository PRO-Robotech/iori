// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/PRO-Robotech/corelib/authz/catalogderive"
	_ "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
	"github.com/bufbuild/protocompile"
	httpannotations "google.golang.org/genproto/googleapis/api/annotations"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
)

func TestKanamePolicyDescriptors(t *testing.T) {
	const ioriPackage = "kacho.cloud.iori.v1"

	data, err := os.ReadFile("../../../deploy/kaname/policy-targets.json")
	if err != nil {
		t.Fatal(err)
	}
	var policy struct {
		RPCs []struct {
			RPC        string `json:"rpc"`
			Endpoint   string `json:"endpoint"`
			Permission string `json:"permission"`
			Lane       string `json:"lane"`
			Target     string `json:"target"`
			Action     string `json:"action"`
		} `json:"rpcs"`
	}
	if err := json.Unmarshal(data, &policy); err != nil {
		t.Fatal(err)
	}
	derived, err := catalogderive.Derive(ioriPackage)
	if err != nil {
		t.Fatal(err)
	}
	descriptors := make(map[string]protoreflect.MethodDescriptor, len(derived))
	catalogderive.RangeAnnotated([]string{ioriPackage}, func(method string, md protoreflect.MethodDescriptor, _ catalogderive.Annotations) {
		descriptors[method] = md
	})

	source := sourceMethods(t)
	for method, md := range descriptors {
		sourceMethod, ok := source[method]
		if !ok || !proto.Equal(methodOptions(t, sourceMethod), methodOptions(t, md)) ||
			sourceMethod.Input().FullName() != md.Input().FullName() || sourceMethod.Output().FullName() != md.Output().FullName() ||
			sourceMethod.IsStreamingClient() != md.IsStreamingClient() || sourceMethod.IsStreamingServer() != md.IsStreamingServer() {
			t.Errorf("%s source proto and generated descriptors disagree; regenerate the Iori API", method)
		}
		delete(source, method)
	}
	for method := range source {
		t.Errorf("%s source proto RPC missing from generated descriptors", method)
	}

	seen := make(map[string]bool, len(policy.RPCs))
	for _, row := range policy.RPCs {
		method := "/" + row.RPC
		if seen[method] {
			t.Errorf("duplicated policy RPC %s", method)
		}
		seen[method] = true
		entry, ok := derived[method]
		if !ok {
			t.Errorf("%s missing from catalogderive", method)
			continue
		}
		md := descriptors[method]
		ann := catalogderive.AnnotationsOf(md)
		if entry.Permission != row.Permission || entry.Public {
			t.Errorf("%s catalogderive permission or authentication differs: permission=%q, public=%t", method, entry.Permission, entry.Public)
		}
		switch row.Lane {
		case "project", "project_then_owner":
			if row.Target != "project" || entry.ScopeFiltered || entry.Relation != row.Action ||
				ann.ScopeObjectType != "project" || ann.ScopeFromRequestField != "project_id" ||
				ann.ScopeObjectTypeFromRequest != "" || entry.Extract == nil {
				t.Errorf("%s does not check %s on the native project_id target: %+v", method, row.Action, ann)
			}
		case "scope_filtered":
			if !entry.ScopeFiltered || entry.Relation != "" || entry.Extract != nil ||
				ann.ScopeObjectType != "" || ann.ScopeFromRequestField != "" || ann.ScopeObjectTypeFromRequest != "" {
				t.Errorf("%s does not delegate exact-object authorization to Iori: %+v", method, ann)
			}
		default:
			t.Errorf("%s unknown policy lane %q", method, row.Lane)
		}
		if endpoint := descriptorEndpoint(methodOptions(t, md)); endpoint != row.Endpoint {
			t.Errorf("%s HTTP binding = %q, policy = %q", method, endpoint, row.Endpoint)
		}
	}
	for method := range derived {
		if !seen[method] {
			t.Errorf("catalogderive RPC %s missing from policy", method)
		}
	}
	t.Logf("compared %d catalogderive entries with %d policy RPCs", len(derived), len(policy.RPCs))
}

func sourceMethods(t *testing.T) map[string]protoreflect.MethodDescriptor {
	t.Helper()
	iori := &protocompile.SourceResolver{ImportPaths: []string{"../../../proto"}}
	resolver := protocompile.ResolverFunc(func(path string) (protocompile.SearchResult, error) {
		if strings.HasPrefix(path, "kacho/cloud/iori/") {
			return iori.FindFileByPath(path)
		}
		file, err := protoregistry.GlobalFiles.FindFileByPath(path)
		return protocompile.SearchResult{Desc: file}, err
	})
	compiler := protocompile.Compiler{Resolver: protocompile.WithStandardImports(resolver)}
	files, err := compiler.Compile(context.Background(), "kacho/cloud/iori/v1/iori_service.proto")
	if err != nil {
		t.Fatalf("compile Iori proto source: %v", err)
	}
	methods := make(map[string]protoreflect.MethodDescriptor)
	for _, file := range files {
		for i := range file.Services().Len() {
			service := file.Services().Get(i)
			for j := range service.Methods().Len() {
				method := service.Methods().Get(j)
				methods["/"+string(service.FullName())+"/"+string(method.Name())] = method
			}
		}
	}
	return methods
}

func methodOptions(t *testing.T, md protoreflect.MethodDescriptor) *descriptorpb.MethodOptions {
	t.Helper()
	// The source compiler represents extensions as dynamic messages. Decode into
	// the registered MethodOptions type before comparing HTTP and authz options.
	raw, err := proto.Marshal(md.Options())
	if err != nil {
		t.Fatalf("encode options for %s: %v", md.FullName(), err)
	}
	options := new(descriptorpb.MethodOptions)
	if err := proto.Unmarshal(raw, options); err != nil {
		t.Fatalf("decode options for %s: %v", md.FullName(), err)
	}
	return options
}

func descriptorEndpoint(options *descriptorpb.MethodOptions) string {
	if !proto.HasExtension(options, httpannotations.E_Http) {
		return "private-grpc"
	}
	rule := proto.GetExtension(options, httpannotations.E_Http).(*httpannotations.HttpRule)
	if len(rule.GetAdditionalBindings()) != 0 {
		return "unexpected additional HTTP bindings"
	}
	for _, binding := range []struct{ method, path string }{
		{"GET", rule.GetGet()}, {"POST", rule.GetPost()}, {"PUT", rule.GetPut()},
		{"PATCH", rule.GetPatch()}, {"DELETE", rule.GetDelete()},
	} {
		if path, ok := strings.CutPrefix(binding.path, "/iori/v1/"); ok {
			return binding.method + " /" + path
		}
	}
	return "unexpected HTTP binding"
}

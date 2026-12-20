// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp

import (
	"net/http"
	"regexp"
	"testing"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	httpannotations "google.golang.org/genproto/googleapis/api/annotations"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestMetricRoutesFollowPublicRPCDescriptors(t *testing.T) {
	edge := &edge{
		reservationsEnabled: true, confirmationEnabled: true, catalogEnabled: true,
		historyEnabled: true, auditEnabled: true, assignmentsEnabled: true, statusEnabled: true, vaultEnabled: true,
		workloadEnrollmentEnabled: true, environmentWithdrawalEnabled: true,
	}
	parameter := regexp.MustCompile(`\{[a-z_]+\}`)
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
				verb, template := httpRulePattern(t, rule)
				path := parameter.ReplaceAllString(template, "synthetic-tenant-resource")
				want := "/" + string(service.FullName()) + "/" + string(method.Name())
				if _, got, allowed := edge.route(verb, path); !allowed || got != want {
					t.Errorf("%s %s: got %q, matched=%t, want %s", verb, template, got, allowed, want)
				}
				count++
			}
		}
	}
	if count != 36 {
		t.Fatalf("checked %d bindings, want 34 Iori and 2 common operation bindings", count)
	}
}

func httpRulePattern(t *testing.T, rule *httpannotations.HttpRule) (string, string) {
	t.Helper()
	if len(rule.GetAdditionalBindings()) != 0 {
		t.Fatal("verify additional HTTP bindings when adding them to the contract")
	}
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

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package admissiontest

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured/unstructuredscheme"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/sets"
	auditapi "k8s.io/apiserver/pkg/apis/audit"
	auditv1 "k8s.io/apiserver/pkg/apis/audit/v1"
	"k8s.io/apiserver/pkg/audit"
	"k8s.io/apiserver/pkg/audit/policy"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	requestinfo "k8s.io/apiserver/pkg/endpoints/request"
	auditlog "k8s.io/apiserver/plugin/pkg/audit/log"
)

func TestKindCNPGAuditPolicy(t *testing.T) {
	const (
		policyPath = "../../../../kind-mvp/prerequisites/node/cnpg-audit-policy.yaml"
		cnpg       = "/apis/postgresql.cnpg.io/v1"
		target     = cnpg + "/namespaces/prt-cnpg/"
	)
	loaded, err := policy.LoadPolicyFromFile(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	evaluator := policy.NewPolicyRuleEvaluator(loaded)
	writer := &user.DefaultInfo{Name: "system:serviceaccount:prt-iori:iori-controller", UID: "writer-uid",
		Groups: []string{"system:serviceaccounts", "system:serviceaccounts:prt-iori", "system:authenticated"}}
	actors := []struct {
		name string
		user user.Info
	}{
		{"writer", writer},
		{"other_actor", &user.DefaultInfo{Name: "unrelated-user", UID: "other-uid", Groups: []string{"system:authenticated"}}},
	}
	for _, resource := range []struct{ kind, name string }{
		{"Cluster", "clusters"}, {"Database", "databases"}, {"DatabaseRole", "databaseroles"},
	} {
		for _, actor := range actors {
			t.Run(resource.kind+"/"+actor.name, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodPost, target+resource.name+"?dryRun=All&fieldManager=iori-audit-test&fieldValidation=Strict", nil)
				attrs := cnpgAuditAttributes(t, req, actor.user)
				cfg := evaluator.EvaluatePolicyRule(attrs)
				if cfg.Level != auditapi.LevelRequestResponse {
					t.Fatalf("CREATE audit level is %q, want %q", cfg.Level, auditapi.LevelRequestResponse)
				}
				assertCNPGAuditDenialStages(t, req, attrs, resource.kind, cfg)
			})
		}
	}

	// Writer attribution requires audit metadata in prt-cnpg. Recording
	// either body would expose the database login or a private TLS key.
	for _, tc := range []struct{ name, method, path string }{
		{"secret_create", http.MethodPost, "/api/v1/namespaces/prt-cnpg/secrets"},
		{"secret_update", http.MethodPut, "/api/v1/namespaces/prt-cnpg/secrets/cnpg-app"},
		{"secret_patch", http.MethodPatch, "/api/v1/namespaces/prt-cnpg/secrets/cnpg-app"},
	} {
		for _, actor := range actors {
			t.Run(tc.name+"/"+actor.name, func(t *testing.T) {
				req := httptest.NewRequest(tc.method, tc.path, nil)
				attrs := cnpgAuditAttributes(t, req, actor.user)
				if got := evaluator.EvaluatePolicyRule(attrs).Level; got != auditapi.LevelMetadata {
					t.Fatalf("%s %s audit level is %q, want Metadata", tc.method, tc.path, got)
				}
			})
		}
	}
	for _, tc := range []struct{ name, method, path string }{
		{"secret_read", http.MethodGet, "/api/v1/namespaces/prt-cnpg/secrets/cnpg-app"},
		{"secret_list", http.MethodGet, "/api/v1/namespaces/prt-cnpg/secrets"},
		{"secret_delete", http.MethodDelete, "/api/v1/namespaces/prt-cnpg/secrets/cnpg-app"},
		{"other_namespace_secret", http.MethodPost, "/api/v1/namespaces/prt-iori/secrets"},
		{"pod_create", http.MethodPost, "/api/v1/namespaces/prt-cnpg/pods"},
		{"non_resource", http.MethodGet, "/readyz"},
		{"discovery", http.MethodGet, cnpg},
		{"other_namespace_cluster", http.MethodPost, cnpg + "/namespaces/prt-iori/clusters"},
		{"other_namespace_database", http.MethodPost, cnpg + "/namespaces/prt-openbao/databases"},
		{"other_namespace_role", http.MethodPost, cnpg + "/namespaces/prt-kaname/databaseroles"},
		{"cluster_scoped_request", http.MethodPost, cnpg + "/clusters"},
		{"cluster_subresource", http.MethodPost, target + "clusters/example/status"},
		{"database_subresource", http.MethodPost, target + "databases/example/status"},
		{"role_subresource", http.MethodPost, target + "databaseroles/example/status"},
		{"other_group", http.MethodPost, "/apis/example.test/v1/namespaces/prt-cnpg/clusters"},
		{"other_cnpg_resource", http.MethodPost, target + "poolers"},
		{"get", http.MethodGet, target + "clusters/example"},
		{"list", http.MethodGet, target + "clusters"},
		{"watch", http.MethodGet, target + "clusters?watch=true"},
		{"patch", http.MethodPatch, target + "databases/example"},
		{"update", http.MethodPut, target + "databaseroles/example"},
		{"delete", http.MethodDelete, target + "clusters/example"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			attrs := cnpgAuditAttributes(t, req, writer)
			if got := evaluator.EvaluatePolicyRule(attrs).Level; got != auditapi.LevelNone {
				t.Fatalf("%s %s audit level is %q, want None", tc.method, tc.path, got)
			}
		})
	}
}

func cnpgAuditAttributes(t *testing.T, req *http.Request, actor user.Info) authorizer.AttributesRecord {
	t.Helper()
	factory := requestinfo.RequestInfoFactory{APIPrefixes: sets.NewString("api", "apis"), GrouplessAPIPrefixes: sets.NewString("api")}
	info, err := factory.NewRequestInfo(req)
	if err != nil {
		t.Fatal(err)
	}
	return authorizer.AttributesRecord{
		User: actor, Verb: info.Verb, Namespace: info.Namespace, APIGroup: info.APIGroup, APIVersion: info.APIVersion,
		Resource: info.Resource, Subresource: info.Subresource, Name: info.Name, ResourceRequest: info.IsResourceRequest, Path: info.Path,
	}
}

func assertCNPGAuditDenialStages(t *testing.T, req *http.Request, attrs authorizer.AttributesRecord, kind string, cfg audit.RequestAuditConfig) {
	t.Helper()
	const auditID = "12345678-1234-4234-8234-123456789abc"
	const annotation = "cnpg-writer.iori.example/synthetic-proof"
	var output bytes.Buffer
	ctx := audit.WithAuditContext(t.Context())
	audit.WithAuditID(ctx, auditID)
	ac := audit.AuditContextFrom(ctx)
	if err := ac.Init(cfg, auditlog.NewBackend(&output, auditlog.FormatJson, auditv1.SchemeGroupVersion)); err != nil {
		t.Fatal(err)
	}
	started := time.Now().UTC().Truncate(time.Microsecond)
	audit.LogRequestMetadata(ctx, req, started, attrs)
	if !ac.ProcessEventStage(ctx, auditapi.StageRequestReceived) {
		t.Fatal("audit backend rejected RequestReceived")
	}

	// Supply the synthetic handler's objects between the same two stages as a
	// normal API-server response, then read the standard JSON log output.
	version := schema.GroupVersion{Group: attrs.APIGroup, Version: attrs.APIVersion}
	draft := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": version.String(), "kind": kind,
		"metadata": map[string]any{"namespace": attrs.Namespace, "name": "test-create"},
		"spec":     map[string]any{"marker": "synthetic CNPG input"},
	}}
	audit.LogRequestObject(ctx, draft, version, version.WithResource(attrs.Resource), "", unstructuredscheme.NewUnstructuredNegotiatedSerializer())
	audit.AddAuditAnnotation(ctx, annotation, "synthetic")
	denial := &metav1.Status{Status: metav1.StatusFailure, Reason: metav1.StatusReasonForbidden, Code: http.StatusForbidden, Message: "synthetic denial"}
	audit.LogResponseObject(ctx, denial, metav1.Unversioned, audit.Codecs)
	if !ac.ProcessEventStage(ctx, auditapi.StageResponseComplete) {
		t.Fatal("audit backend rejected ResponseComplete")
	}

	lines := bytes.Split(output.Bytes(), []byte{'\n'})
	if len(lines) != 3 || len(lines[2]) != 0 {
		t.Fatalf("expected RequestReceived and ResponseComplete in JSONL, got %q", output.Bytes())
	}
	stages := []auditv1.Stage{auditv1.StageRequestReceived, auditv1.StageResponseComplete}
	for i, stage := range stages {
		var event auditv1.Event
		if err := json.Unmarshal(lines[i], &event); err != nil {
			t.Fatalf("decode %s: %v", stage, err)
		}
		if event.APIVersion != auditv1.SchemeGroupVersion.String() || event.Kind != "Event" || event.AuditID != auditID ||
			event.Stage != stage || event.Level != auditv1.LevelRequestResponse || event.Verb != "create" ||
			event.RequestURI != req.URL.RequestURI() || event.User.Username != attrs.User.GetName() || event.User.UID != attrs.User.GetUID() ||
			!reflect.DeepEqual(event.User.Groups, attrs.User.GetGroups()) || !event.RequestReceivedTimestamp.Time.Equal(started) ||
			event.ObjectRef == nil || event.ObjectRef.Namespace != attrs.Namespace || event.ObjectRef.APIGroup != attrs.APIGroup ||
			event.ObjectRef.APIVersion != attrs.APIVersion || event.ObjectRef.Resource != attrs.Resource || event.ObjectRef.Subresource != "" {
			t.Fatalf("%s identity or target changed: %s", stage, lines[i])
		}
		if stage == auditv1.StageRequestReceived {
			if !event.StageTimestamp.Time.Equal(started) || event.ObjectRef.Name != "" || event.ObjectRef.UID != "" ||
				event.Annotations[annotation] != "" || event.RequestObject != nil || event.ResponseStatus != nil || event.ResponseObject != nil {
				t.Fatalf("RequestReceived has fields from a later stage: %s", lines[i])
			}
			continue
		}
		if event.StageTimestamp.Time.Before(started) || event.ObjectRef.Name != draft.GetName() || event.Annotations[annotation] != "synthetic" ||
			event.RequestObject == nil || event.ResponseStatus == nil || event.ResponseObject == nil {
			t.Fatalf("ResponseComplete lost the exact object or denial: %s", lines[i])
		}
		var object unstructured.Unstructured
		var status metav1.Status
		if err := json.Unmarshal(event.RequestObject.Raw, &object); err != nil || !reflect.DeepEqual(object.Object, draft.Object) {
			t.Fatalf("ResponseComplete changed the request body: %v, %s", err, event.RequestObject.Raw)
		}
		if err := json.Unmarshal(event.ResponseObject.Raw, &status); err != nil || status.Kind != "Status" || status.APIVersion != "v1" ||
			status.Code != denial.Code || status.Reason != denial.Reason || status.Message != denial.Message ||
			event.ResponseStatus.Code != denial.Code || event.ResponseStatus.Reason != denial.Reason || event.ResponseStatus.Message != denial.Message {
			t.Fatalf("ResponseComplete changed the denial status: %v, %s", err, event.ResponseObject.Raw)
		}
	}
}

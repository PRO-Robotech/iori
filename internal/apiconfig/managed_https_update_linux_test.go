// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/nativeadmission"
)

func TestManagedHTTPSRuntimeAuthorizesPortUpdateThroughTheInstalledWebhook(t *testing.T) {
	f := newManagedHTTPSRuntimePortFixture(t, 8081)
	server, err := f.workload.openNativeWorkloadAdmission(f.config, nil)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := f.workload.planManagedHTTPS(t.Context(), f.scope, "app", f.version)
	if err != nil {
		t.Fatal(err)
	}
	manifests, err := plan.Manifests()
	if err != nil {
		t.Fatal(err)
	}
	const apiVersion = "networking.k8s.io/v1"
	const uid = "a7abf8c8-1683-462b-9ae2-738a0d031909"
	const stamp = "2026-12-18T01:00:00Z"
	metadata := func(obj map[string]any, generation int) map[string]any {
		meta := obj["metadata"].(map[string]any)
		meta["uid"], meta["resourceVersion"], meta["creationTimestamp"], meta["generation"] = uid, "42", stamp, generation
		return meta
	}
	fieldManager := func(manager string, fields map[string]any) map[string]any {
		return map[string]any{"manager": manager, "apiVersion": apiVersion, "operation": "Update",
			"time": stamp, "fieldsType": "FieldsV1", "fieldsV1": map[string]any{"f:spec": fields}}
	}
	var old, updated map[string]any
	if err := json.Unmarshal(manifests[0], &old); err != nil || old["kind"] != "NetworkPolicy" {
		t.Fatalf("expected NetworkPolicy manifest: %v", err)
	}
	if err := json.Unmarshal(manifests[0], &updated); err != nil {
		t.Fatal(err)
	}
	old["spec"].(map[string]any)["ingress"].([]any)[0].(map[string]any)["ports"].([]any)[0].(map[string]any)["port"] = 8080
	oldMeta, updatedMeta := metadata(old, 1), metadata(updated, 2)
	oldMeta["managedFields"] = []any{fieldManager("Go-http-client", map[string]any{
		"f:podSelector": map[string]any{}, "f:ingress": map[string]any{},
	})}
	updatedMeta["managedFields"] = []any{
		fieldManager("Go-http-client", map[string]any{"f:podSelector": map[string]any{}}),
		fieldManager(kubeobserve.ManagedHTTPSUpdateFieldManager, map[string]any{"f:ingress": map[string]any{}}),
	}
	canonical, err := jcs.Transform(marshalManagedHTTPSFixture(t, old))
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().UTC().Add(5 * time.Second)
	ctx, cancel := context.WithDeadline(t.Context(), deadline)
	defer cancel()
	a := kubeobserve.ManagedHTTPSUpdateAttempt{
		InstallationID: f.scope.InstallationID, ClusterID: f.fence.Object.ClusterID, ComponentID: "app",
		Address: kubeobserve.RouteReferenceAddress(f.scope.Address), NamespaceUID: f.fence.Object.NamespaceUID, DeploymentUID: f.fence.Object.UID,
		ServiceAccountUID: managedHTTPSFixtureApp,
		APIVersion:        apiVersion, Kind: "NetworkPolicy", Resource: "networkpolicies", Name: oldMeta["name"].(string), UID: uid,
		ResourceVersion: "42", OldObjectSHA256: fmt.Sprintf("sha256:%x", sha256.Sum256(canonical)),
		Revision: f.version, BeforePort: 8080, AfterPort: 8081, DispatchBefore: deadline,
	}
	guard := f.workload.managedHTTPS().guard
	if _, err := guard.WriterCredentials(ctx); err != nil {
		t.Fatal(err)
	}
	finish, err := guard.BeginUpdate(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	defer finish()
	request := marshalManagedHTTPSFixture(t, map[string]any{"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "request": map[string]any{
		"operation": "UPDATE", "uid": "a7abf8c8-1683-462b-9ae2-738a0d031910", "namespace": a.Address.AccountID, "name": a.Name,
		"kind":     map[string]string{"group": "networking.k8s.io", "version": "v1", "kind": a.Kind},
		"resource": map[string]string{"group": "networking.k8s.io", "version": "v1", "resource": a.Resource},
		"options": map[string]string{"apiVersion": "meta.k8s.io/v1", "kind": "UpdateOptions",
			"fieldManager": kubeobserve.ManagedHTTPSUpdateFieldManager, "fieldValidation": "Strict"},
		"object": updated, "oldObject": old,
		"userInfo": map[string]any{"username": "system:serviceaccount:prt-iori:iori-controller", "uid": managedHTTPSFixtureWriter,
			"groups": []string{"system:authenticated", "system:serviceaccounts", "system:serviceaccounts:prt-iori"},
			"extra": map[string][]string{
				"authentication.kubernetes.io/pod-name":      {"iori-controller-fixture"},
				"authentication.kubernetes.io/pod-uid":       {installationFixturePodUID},
				"authentication.kubernetes.io/credential-id": {"JTI=" + managedHTTPSFixtureAudit},
			},
		},
	}})
	for _, mode := range []string{"closed", "base"} {
		f.target.TrustedBuildState.Mode = mode
		reply := managedHTTPSFixtureReview(t, server, nativeadmission.ManagedHTTPSCreatePath, request)
		var result struct{ Response struct{ Allowed bool } }
		if reply.Code != http.StatusOK || json.Unmarshal(reply.Body.Bytes(), &result) != nil ||
			result.Response.Allowed != (mode == "base") {
			t.Fatalf("policy %q, unexpected UPDATE decision: %s", mode, reply.Body.String())
		}
	}
}

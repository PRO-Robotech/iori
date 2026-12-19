// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestManagedHTTPSCreateAdmissionMatchesWriterAndKubernetesDefaults(t *testing.T) {
	profile, target := managedHTTPSFixtureInputs()
	plan, err := PlanManagedHTTPSRoute(profile, target)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range plan.objects {
		t.Run(item.resource.kind, func(t *testing.T) {
			attempt, obj := managedHTTPSAdmissionTestBody(t, plan, item)
			obj["metadata"].(map[string]any)["creationTimestamp"] = nil
			defaultManagedHTTPSAdmissionTestObject(item.resource.kind, obj)
			if !attempt.MatchesCreateAuditRequest(marshalManagedHTTPSAdmissionTest(t, obj)) {
				t.Fatal("decoded Kubernetes audit request differs from writer's canonical digest")
			}
			uid := routeReferenceTestUID(96)
			admissionMetadataForTest(obj, uid)
			if got, err := plan.CheckCreateAdmission(attempt, marshalManagedHTTPSAdmissionTest(t, obj)); err != nil || got != UID(uid) {
				t.Fatalf("candidate = %s, %v", got, err)
			}
			if attempt.MatchesCreateAuditRequest(marshalManagedHTTPSAdmissionTest(t, obj)) {
				t.Fatal("accepted the final object as the audit request")
			}
		})
	}
}

func TestManagedHTTPSCreateAdmissionRejectsScopeAndExposureDrift(t *testing.T) {
	profile, target := managedHTTPSFixtureInputs()
	plan, err := PlanManagedHTTPSRoute(profile, target)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, kind string
		edit       func(httpsFixtureObject, *ManagedHTTPSCreateAttempt)
	}{
		{"namespace UID", "HTTPRoute", func(o httpsFixtureObject, _ *ManagedHTTPSCreateAttempt) {
			o["metadata"].(map[string]any)["annotations"].(map[string]any)[managedHTTPSNamespaceUID] = routeReferenceTestUID(20)
		}},
		{"foreign route observability binding", "HTTPRoute", func(o httpsFixtureObject, _ *ManagedHTTPSCreateAttempt) {
			o["metadata"].(map[string]any)["annotations"].(map[string]any)[managedHTTPSAccessLogAnnotation] =
				plan.accessLogBinding("HTTPRoute", routeReferenceTestUID(20))
		}},
		{"different route CREATE reservation", "HTTPRoute", func(_ httpsFixtureObject, a *ManagedHTTPSCreateAttempt) {
			a.AuditID = routeReferenceTestUID(20)
		}},
		{"proxy logs raw request path", "EnvoyProxy", func(o httpsFixtureObject, _ *ManagedHTTPSCreateAttempt) {
			proxy := o["spec"].(map[string]any)
			log := proxy["telemetry"].(map[string]any)["accessLog"].(map[string]any)["settings"].([]any)[0].(map[string]any)
			log["format"].(map[string]any)["json"].(map[string]any)["path"] = "%REQ(:PATH)%"
		}},
		{"different owning Deployment", "Certificate", func(o httpsFixtureObject, _ *ManagedHTTPSCreateAttempt) {
			o["metadata"].(map[string]any)["ownerReferences"].([]any)[0].(map[string]any)["uid"] = routeReferenceTestUID(20)
		}},
		{"same candidate as parent", "Gateway", func(o httpsFixtureObject, a *ManagedHTTPSCreateAttempt) {
			o["metadata"].(map[string]any)["uid"] = a.NamespaceUID
		}},
		{"cut scope mismatch", "Gateway", func(_ httpsFixtureObject, a *ManagedHTTPSCreateAttempt) { a.ProjectID = "other-project" }},
		{"extra SAN", "Certificate", func(o httpsFixtureObject, _ *ManagedHTTPSCreateAttempt) {
			o["spec"].(map[string]any)["dnsNames"] = []string{plan.Hostname(), "other-app.test"}
		}},
		{"external IP", "Service", func(o httpsFixtureObject, _ *ManagedHTTPSCreateAttempt) {
			o["spec"].(map[string]any)["externalIPs"] = []string{"192.0.2.4"}
		}},
		{"headless Service", "Service", func(o httpsFixtureObject, _ *ManagedHTTPSCreateAttempt) {
			o["spec"].(map[string]any)["clusterIP"] = "None"
		}},
		{"requested IP in managed fields", "Service", func(o httpsFixtureObject, _ *ManagedHTTPSCreateAttempt) {
			fields := o["metadata"].(map[string]any)["managedFields"].([]any)[0].(map[string]any)
			fields["fieldsV1"].(map[string]any)["f:spec"].(map[string]any)["f:clusterIP"] = map[string]any{}
		}},
		{"other Gateway listener status", "Gateway", func(o httpsFixtureObject, _ *ManagedHTTPSCreateAttempt) {
			o["status"] = map[string]any{"conditions": []any{httpsCondition("Accepted", "Accepted")}}
		}},
		{"foreign backend", "HTTPRoute", func(o httpsFixtureObject, _ *ManagedHTTPSCreateAttempt) {
			backend := o["spec"].(map[string]any)["rules"].([]any)[0].(map[string]any)["backendRefs"].([]any)[0].(map[string]any)
			backend["namespace"] = "other-account"
		}},
		{"permissive ingress", "NetworkPolicy", func(o httpsFixtureObject, _ *ManagedHTTPSCreateAttempt) {
			o["spec"].(map[string]any)["ingress"] = []any{map[string]any{}}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			for _, item := range plan.objects {
				if item.resource.kind != test.kind {
					continue
				}
				attempt, obj := managedHTTPSAdmissionTestBody(t, plan, item)
				defaultManagedHTTPSAdmissionTestObject(item.resource.kind, obj)
				admissionMetadataForTest(obj, routeReferenceTestUID(96))
				test.edit(obj, &attempt)
				if uid, err := plan.CheckCreateAdmission(attempt, marshalManagedHTTPSAdmissionTest(t, obj)); err == nil || uid != "" {
					t.Fatalf("admitted altered candidate: %v", err)
				}
				return
			}
			t.Fatal("route did not include the expected kind")
		})
	}
}

func TestManagedHTTPSCreateWorkloadDetectsNamespaceRace(t *testing.T) {
	for _, change := range []string{"", "update", "replacement"} {
		t.Run("namespace-"+change, func(t *testing.T) {
			f := newManagedHTTPSFixture(t)
			namespace := "/api/v1/namespaces/" + f.route.target.Address.AccountID
			switch change {
			case "update":
				f.changedPath = namespace
			case "replacement":
				f.kube[namespace]["metadata"].(map[string]any)["uid"] = routeReferenceTestUID(90)
			}
			_, err := f.run(t, func(o *ManagedHTTPSObserver) (ManagedHTTPSObservation, error) {
				return ManagedHTTPSObservation{}, o.VerifyCreateWorkload(t.Context(), f.route)
			})
			if change == "" && err != nil || change != "" && !errors.Is(err, ErrManagedHTTPSMismatch) {
				t.Fatalf("namespace check: %v", err)
			}
		})
	}
}

func managedHTTPSAdmissionTestBody(t *testing.T, plan *ManagedHTTPSRoute, item managedHTTPSObject) (ManagedHTTPSCreateAttempt, httpsFixtureObject) {
	t.Helper()
	claim := managedHTTPSClaim{AuditID: routeReferenceTestUID(95), CreateBefore: time.Now().UTC().Add(time.Minute),
		CreateVersion: ManagedHTTPSRevision{Generation: 1, Revision: 1, TargetsDigest: "sha256:" + strings.Repeat("a", 64)},
		Pending:       marshalManagedHTTPSAdmissionTest(t, item.spec)}
	attempt, raw, err := (managedHTTPSWrite{plan: plan}).createRequest(item.resource, claim)
	if err != nil {
		t.Fatal(err)
	}
	var obj httpsFixtureObject
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatal(err)
	}
	return attempt, obj
}

func defaultManagedHTTPSAdmissionTestObject(kind string, obj httpsFixtureObject) {
	spec := obj["spec"].(map[string]any)
	switch kind {
	case "Service":
		spec["internalTrafficPolicy"], spec["sessionAffinity"] = "Cluster", "None"
		obj["status"] = map[string]any{"loadBalancer": map[string]any{}}
	case "Certificate":
		spec["isCA"], spec["encodeUsagesInRequest"] = false, true
	case "EnvoyProxy":
		spec["logging"] = map[string]any{"level": map[string]any{"default": "warn"}}
		kubernetes := spec["provider"].(map[string]any)["kubernetes"].(map[string]any)
		kubernetes["envoyService"].(map[string]any)["externalTrafficPolicy"] = "Local"
	case "Gateway":
		obj["status"] = map[string]any{"conditions": []any{
			map[string]any{"lastTransitionTime": "1970-01-01T00:00:00Z", "message": "Waiting for controller", "reason": "Pending", "status": "Unknown", "type": "Accepted"},
			map[string]any{"lastTransitionTime": "1970-01-01T00:00:00Z", "message": "Waiting for controller", "reason": "Pending", "status": "Unknown", "type": "Programmed"},
		}}
	case "HTTPRoute":
		rule := spec["rules"].([]any)[0].(map[string]any)
		rule["matches"] = []any{map[string]any{"path": map[string]any{"type": "PathPrefix", "value": "/"}}}
		rule["backendRefs"].([]any)[0].(map[string]any)["weight"] = 1
	}
}

func admissionMetadataForTest(obj httpsFixtureObject, uid string) {
	const stamp = "2026-12-18T12:00:00Z"
	metadata := obj["metadata"].(map[string]any)
	metadata["uid"], metadata["creationTimestamp"], metadata["generation"] = uid, stamp, 1
	metadata["managedFields"] = []any{map[string]any{
		"manager": "Go-http-client", "time": stamp, "apiVersion": obj["apiVersion"], "operation": "Update", "fieldsType": "FieldsV1",
		"fieldsV1": map[string]any{"f:metadata": map[string]any{"f:annotations": map[string]any{}}, "f:spec": map[string]any{"f:selector": map[string]any{}}},
	}}
	if obj["kind"] == "Service" {
		spec := obj["spec"].(map[string]any)
		spec["clusterIP"], spec["clusterIPs"] = "10.96.0.12", []string{"10.96.0.12"}
		spec["ipFamilies"], spec["ipFamilyPolicy"] = []string{"IPv4"}, "SingleStack"
	}
}

func marshalManagedHTTPSAdmissionTest(t *testing.T, obj any) []byte {
	t.Helper()
	raw, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

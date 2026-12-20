// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestManagedHTTPSAccessLogEnvelopeIsExactAcrossWorkloadChanges(t *testing.T) {
	profile, target := managedHTTPSFixtureInputs()
	target.Address.ProjectID, target.ProbePath = "private-project-marker", "/private-probe-marker"
	plan, err := PlanManagedHTTPSRoute(profile, target)
	if err != nil {
		t.Fatal(err)
	}
	proxy := accessLogTestManifest(t, plan, "EnvoyProxy")
	const resource = "xds.route_metadata.filter_metadata['envoy-gateway']['resources']"
	const row = resource + "[0]"
	const binding = row + "['annotations']['iori-observability-binding']"
	want := map[string]any{"accessLog": map[string]any{"settings": []any{map[string]any{
		"type": "Route",
		"matches": []any{"size(" + resource + ") == 1 && " + row + "['kind'] == 'HTTPRoute' && " +
			row + "['namespace'] == '" + target.Address.AccountID + "' && " + row + "['name'] == '" + plan.name + "' && " +
			"size(" + binding + ") == 64 && " + binding + ".matches('^[0-9a-f]+$')"},
		"format": map[string]any{"type": "JSON", "json": map[string]any{
			"schema":               "iori.gateway.access.v2",
			"route_resource_count": "%CEL(size(" + resource + "))%",
			"route_kind":           "%CEL(" + row + "['kind'])%",
			"route_namespace":      "%CEL(" + row + "['namespace'])%",
			"route_name":           "%CEL(" + row + "['name'])%",
			"route_binding":        "%CEL(" + binding + ")%",
			"method":               "%CEL(request.method in ['GET','HEAD','POST','PUT','PATCH','DELETE','OPTIONS','CONNECT','TRACE'] ? request.method : 'OTHER')%",
			"request_start":        "%START_TIME(%s.%9f)%",
			"status":               "%RESPONSE_CODE%",
			"duration_ms":          "%DURATION%",
			"bytes_received":       "%BYTES_RECEIVED%",
			"bytes_sent":           "%BYTES_SENT%",
		}},
		"sinks": []any{map[string]any{"type": "File", "file": map[string]any{"path": "/dev/stdout"}}},
	}}}}
	if actual := proxy["spec"].(map[string]any)["telemetry"]; !reflect.DeepEqual(actual, want) {
		t.Fatalf("unexpected access log telemetry: %+v", actual)
	}
	for _, value := range []string{target.Address.ProjectID, target.ProbePath, plan.Hostname(), target.Deployment.UID, target.Deployment.Name} {
		if strings.Contains(string(marshalManagedHTTPSAdmissionTest(t, want)), value) {
			t.Fatalf("proxy log config includes workload or request data: %s", value)
		}
	}
	target.Port, target.ProbePath = 9000, "/updated"
	target.Deployment.UID, target.Deployment.Name = routeReferenceTestUID(99), "replacement-deployment"
	updated, err := PlanManagedHTTPSRoute(profile, target)
	if err != nil {
		t.Fatal(err)
	}
	updatedProxy := accessLogTestManifest(t, updated, "EnvoyProxy")
	if !reflect.DeepEqual(proxy["spec"], updatedProxy["spec"]) ||
		!reflect.DeepEqual(proxy["metadata"].(map[string]any)["annotations"], updatedProxy["metadata"].(map[string]any)["annotations"]) {
		t.Fatal("web revision or Deployment identity changed the EnvoyProxy config")
	}
}

func TestManagedHTTPSAccessLogBindingUsesScopeAndDurableCreate(t *testing.T) {
	profile, target := managedHTTPSFixtureInputs()
	plan, err := PlanManagedHTTPSRoute(profile, target)
	if err != nil {
		t.Fatal(err)
	}
	const annotation = "gateway.envoyproxy.io/iori-observability-binding"
	gateway := accessLogTestManifest(t, plan, "Gateway")["metadata"].(map[string]any)["annotations"].(map[string]any)
	proxy := accessLogTestManifest(t, plan, "EnvoyProxy")["metadata"].(map[string]any)["annotations"].(map[string]any)
	owner := gateway[annotation].(string)
	if !validWorkloadMarker(owner, "") || proxy[annotation] != owner {
		t.Fatal("gateway and EnvoyProxy lack the same reserved owner marker")
	}
	for _, kind := range []string{"HTTPRoute", "Service", "NetworkPolicy", "Certificate"} {
		preview := accessLogTestManifest(t, plan, kind)["metadata"].(map[string]any)["annotations"].(map[string]any)
		if _, found := preview[annotation]; found {
			t.Fatalf("unbound plan gave %s a reserved observability marker", kind)
		}
	}
	initial := accessLogTestRouteDigest(t, plan, routeReferenceTestUID(50))
	if initial == owner || initial == accessLogTestRouteDigest(t, plan, routeReferenceTestUID(51)) {
		t.Fatal("route digest must distinguish the gateway marker and later CREATE attempts")
	}
	for _, change := range []struct {
		name   string
		apply  func(*ManagedHTTPSTarget)
		stable bool
	}{
		{"updated web port and probe", func(t *ManagedHTTPSTarget) { t.Port, t.ProbePath = 9000, "/up" }, true},
		{"deployment UID", func(t *ManagedHTTPSTarget) { t.Deployment.UID = routeReferenceTestUID(99) }, false},
		{"namespace UID", func(t *ManagedHTTPSTarget) { t.Deployment.NamespaceUID = routeReferenceTestUID(99) }, false},
		{"Iori Project", func(t *ManagedHTTPSTarget) { t.Address.ProjectID = "private-project" }, false},
	} {
		t.Run(change.name, func(t *testing.T) {
			changed := target
			change.apply(&changed)
			updated, err := PlanManagedHTTPSRoute(profile, changed)
			if err != nil {
				t.Fatal(err)
			}
			if same := accessLogTestRouteDigest(t, updated, routeReferenceTestUID(50)) == initial; same != change.stable {
				t.Fatalf("same digest %t, expected %t", same, change.stable)
			}
		})
	}
	if raw, err := plan.HTTPRouteCreateManifest("arbitrary-marker"); err == nil || raw != nil {
		t.Fatal("invalid CREATE identity obtained a route manifest")
	}
}

func accessLogTestManifest(t *testing.T, plan *ManagedHTTPSRoute, kind string) httpsFixtureObject {
	t.Helper()
	manifests, err := plan.Manifests()
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range manifests {
		var object httpsFixtureObject
		if err := json.Unmarshal(raw, &object); err != nil {
			t.Fatal(err)
		}
		if object["kind"] == kind {
			return object
		}
	}
	t.Fatalf("missing %s in route plan", kind)
	return nil
}

func accessLogTestRouteDigest(t *testing.T, plan *ManagedHTTPSRoute, createID string) string {
	t.Helper()
	raw, err := plan.HTTPRouteCreateManifest(createID)
	if err != nil {
		t.Fatal(err)
	}
	var object struct {
		Metadata struct{ Annotations map[string]string }
	}
	if err := json.Unmarshal(raw, &object); err != nil {
		t.Fatal(err)
	}
	digest := object.Metadata.Annotations[managedHTTPSAccessLogAnnotation]
	if !validWorkloadMarker(digest, "") {
		t.Fatalf("invalid reserved binding: %s", digest)
	}
	return digest
}

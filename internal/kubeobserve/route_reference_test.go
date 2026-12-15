// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"
)

type routeReferenceJSON = map[string]any

type routeReferenceFixture struct {
	binding        RouteReferenceBinding
	route, gateway routeReferenceJSON
	class, service routeReferenceJSON
}

func routeReferenceTestUID(index int) string {
	return fmt.Sprintf("e6c52dd7-465f-44ba-adba-4a585eb%05d", index)
}

func routeReferenceTestObject(ref RouteReferenceObject, kind, apiVersion string, generation int, spec, status routeReferenceJSON) routeReferenceJSON {
	metadata := routeReferenceJSON{"name": ref.Name, "uid": ref.UID, "resourceVersion": strconv.Itoa(101 + generation)}
	if ref.Namespace != "" {
		metadata["namespace"] = ref.Namespace
	}
	if generation != 0 {
		metadata["generation"] = generation
	}
	object := routeReferenceJSON{"kind": kind, "apiVersion": apiVersion, "metadata": metadata, "spec": spec}
	if status != nil {
		object["status"] = status
	}
	return object
}

func routeReferenceTestConditions(generation int, kinds ...string) []routeReferenceJSON {
	conditions := make([]routeReferenceJSON, 0, len(kinds))
	for _, kind := range kinds {
		conditions = append(conditions, routeReferenceJSON{
			"type": kind, "status": "True", "reason": kind, "observedGeneration": generation,
			"lastTransitionTime": "2026-12-14T12:00:00Z",
		})
	}
	return conditions
}

func newRouteReferenceFixture() routeReferenceFixture {
	const account = "acct-1"
	b := RouteReferenceBinding{
		InstallationID: "kacho-kind",
		Address: RouteReferenceAddress{
			AccountID: account, ProjectID: "project-1", ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-0123456789abcdefg",
		},
		ComponentID: "web", RouteID: "route-web", RouteVersion: "velvet-opaque",
		HTTPRoute:      RouteReferenceObject{Namespace: account, Name: "web", UID: routeReferenceTestUID(1)},
		Gateway:        RouteReferenceObject{Namespace: account, Name: "edge", UID: routeReferenceTestUID(2)},
		GatewayClass:   RouteReferenceObject{Name: "envoy", UID: routeReferenceTestUID(3)},
		Service:        RouteReferenceObject{Namespace: account, Name: "backend", UID: routeReferenceTestUID(4)},
		ControllerName: "gateway.envoyproxy.io/prt-envoy", ListenerName: "web",
		Hostname: "app.example.test", TLSSecretName: "app-tls", BackendProtocol: "http", ServicePort: 8080,
	}
	listener := routeReferenceJSON{
		"name": b.ListenerName, "hostname": b.Hostname, "port": 443, "protocol": "HTTPS",
		"tls": routeReferenceJSON{
			"certificateRefs": []routeReferenceJSON{{"name": b.TLSSecretName}},
		},
		"allowedRoutes": routeReferenceJSON{"kinds": []routeReferenceJSON{{"kind": "HTTPRoute"}}},
	}
	parent := routeReferenceJSON{"name": b.Gateway.Name, "sectionName": b.ListenerName}
	fullParent := routeReferenceJSON{
		"group": routeGatewayGroup, "kind": "Gateway", "namespace": account, "name": b.Gateway.Name, "sectionName": b.ListenerName,
	}
	route := routeReferenceTestObject(b.HTTPRoute, "HTTPRoute", routeGatewayVersion, 9, routeReferenceJSON{
		"parentRefs": []routeReferenceJSON{parent}, "hostnames": []string{b.Hostname},
		"rules": []routeReferenceJSON{{
			"backendRefs": []routeReferenceJSON{{"name": b.Service.Name, "port": b.ServicePort}},
			"matches":     []routeReferenceJSON{{"path": routeReferenceJSON{"type": "PathPrefix", "value": "/"}}},
		}},
	}, routeReferenceJSON{"parents": []routeReferenceJSON{{
		"parentRef": fullParent, "controllerName": b.ControllerName,
		"conditions": routeReferenceTestConditions(9, "Accepted", "ResolvedRefs"),
	}}})
	route["metadata"].(routeReferenceJSON)["annotations"] = routeReferenceJSON{routeApplicationAnnotation: b.Address.ApplicationID}
	gateway := routeReferenceTestObject(b.Gateway, "Gateway", routeGatewayVersion, 5, routeReferenceJSON{
		"gatewayClassName": b.GatewayClass.Name, "listeners": []routeReferenceJSON{listener},
		"infrastructure": routeReferenceJSON{"parametersRef": routeReferenceJSON{
			"group": "gateway.envoyproxy.io", "kind": "EnvoyProxy", "name": b.Gateway.Name,
		}},
	}, routeReferenceJSON{
		"conditions": routeReferenceTestConditions(5, "Programmed", "Accepted", "ResolvedRefs"),
		"listeners": []routeReferenceJSON{{
			"name": b.ListenerName, "attachedRoutes": 1,
			"conditions":     routeReferenceTestConditions(5, "Programmed", "Accepted", "ResolvedRefs"),
			"supportedKinds": []routeReferenceJSON{{"group": routeGatewayGroup, "kind": "HTTPRoute"}},
		}},
	})
	class := routeReferenceTestObject(b.GatewayClass, "GatewayClass", routeGatewayVersion, 2, routeReferenceJSON{
		"controllerName": b.ControllerName,
	}, routeReferenceJSON{"conditions": routeReferenceTestConditions(2, "Accepted")})
	service := routeReferenceTestObject(b.Service, "Service", "v1", 0, routeReferenceJSON{
		"type": "ClusterIP", "selector": routeReferenceJSON{"app": "no-running-workloads-needed"},
		"ports": []routeReferenceJSON{{"name": "http", "port": b.ServicePort, "protocol": "TCP"}},
	}, nil)
	return routeReferenceFixture{binding: b, route: route, gateway: gateway, class: class, service: service}
}

type routeReferenceReply struct {
	body routeReferenceJSON
	code int
}

func (f routeReferenceFixture) objects() map[string]routeReferenceReply {
	refs := f.binding.resources()
	return map[string]routeReferenceReply{
		refs.route.path(): {f.route, http.StatusOK}, refs.gateway.path(): {f.gateway, http.StatusOK},
		refs.class.path(): {f.class, http.StatusOK}, refs.service.path(): {f.service, http.StatusOK},
	}
}

func routeReferenceTestReader(t *testing.T, replies, reread map[string]routeReferenceReply) (*RouteReferenceReader, func(string) int) {
	t.Helper()
	var mu sync.Mutex
	hits := make(map[string]int)
	const credential = "sealed-kubernetes-credential"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		path := req.URL.Path
		reply, allowed := replies[path]
		if !allowed || req.Method != http.MethodGet || req.URL.RawQuery != "" ||
			req.Header.Get("Authorization") != "Bearer "+credential || req.Header.Get("Accept") != "application/json" {
			t.Errorf("unexpected kube request %s %s", req.Method, req.URL)
			http.Error(w, "unexpected endpoint", http.StatusForbidden)
			return
		}
		mu.Lock()
		if hits[path] != 0 {
			if next, exists := reread[path]; exists {
				reply = next
			}
		}
		hits[path]++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(reply.code)
		if err := json.NewEncoder(w).Encode(reply.body); err != nil {
			t.Errorf("encode Kubernetes fixture: %v", err)
		}
	}))
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	reader, err := NewRouteReferenceReader(RouteReferenceReaderConfig{
		Origin: server.URL, RootCAs: roots, Timeout: 3 * time.Second,
		Credentials: func(ctx context.Context) (string, error) { return credential, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	return reader, func(path string) int {
		mu.Lock()
		defer mu.Unlock()
		return hits[path]
	}
}

func TestRouteReferenceReaderChecksHTTPSWithNoServingPods(t *testing.T) {
	f := newRouteReferenceFixture()
	replies := f.objects()
	reader, count := routeReferenceTestReader(t, replies, nil)
	got, err := reader.Check(t.Context(), []RouteReferenceBinding{f.binding})
	if err != nil || !slices.Equal(got, []RouteReferenceState{RouteReferenceConfirmed}) {
		t.Fatalf("defaulted Kubernetes chart was unconfirmed: %v, %v", got, err)
	}
	for path := range replies {
		if count(path) != 2 {
			t.Errorf("%s read %d times, want a pair of exact reads", path, count(path))
		}
	}
}

func TestRouteReferenceReaderSharesGatewayServiceAndClassAcrossBatch(t *testing.T) {
	f := newRouteReferenceFixture()
	second := newRouteReferenceFixture()
	second.binding.ComponentID = "admin"
	second.binding.RouteID = "route-admin"
	second.binding.ListenerName = "admin"
	second.binding.Hostname = "admin.example.test"
	second.binding.HTTPRoute.Name = "admin"
	second.binding.HTTPRoute.UID = routeReferenceTestUID(5)
	second.route["metadata"] = routeReferenceJSON{
		"name": second.binding.HTTPRoute.Name, "namespace": second.binding.HTTPRoute.Namespace, "uid": second.binding.HTTPRoute.UID,
		"generation": 9, "resourceVersion": "201", "annotations": routeReferenceJSON{routeApplicationAnnotation: f.binding.Address.ApplicationID},
	}
	routeSpec := second.route["spec"].(routeReferenceJSON)
	routeSpec["hostnames"] = []string{second.binding.Hostname}
	routeSpec["parentRefs"].([]routeReferenceJSON)[0]["sectionName"] = second.binding.ListenerName
	second.route["status"].(routeReferenceJSON)["parents"].([]routeReferenceJSON)[0]["parentRef"].(routeReferenceJSON)["sectionName"] = second.binding.ListenerName
	gatewaySpec := f.gateway["spec"].(routeReferenceJSON)
	secondListener := second.gateway["spec"].(routeReferenceJSON)["listeners"].([]routeReferenceJSON)[0]
	secondListener["name"], secondListener["hostname"] = second.binding.ListenerName, second.binding.Hostname
	gatewaySpec["listeners"] = append(gatewaySpec["listeners"].([]routeReferenceJSON), secondListener)
	gatewayStatus := f.gateway["status"].(routeReferenceJSON)
	secondStatus := second.gateway["status"].(routeReferenceJSON)["listeners"].([]routeReferenceJSON)[0]
	secondStatus["name"] = second.binding.ListenerName
	gatewayStatus["listeners"] = append(gatewayStatus["listeners"].([]routeReferenceJSON), secondStatus)
	replies := f.objects()
	replies[second.binding.resources().route.path()] = routeReferenceReply{second.route, http.StatusOK}
	reader, count := routeReferenceTestReader(t, replies, nil)
	got, err := reader.Check(t.Context(), []RouteReferenceBinding{f.binding, second.binding})
	if err != nil || !slices.Equal(got, []RouteReferenceState{RouteReferenceConfirmed, RouteReferenceConfirmed}) {
		t.Fatalf("batch not confirmed: %v, %v", got, err)
	}
	for path := range replies {
		if count(path) != 2 {
			t.Errorf("%s read %d times across shared batch", path, count(path))
		}
	}
}

func TestRouteReferenceReaderRejectsProvenMismatches(t *testing.T) {
	cases := []struct {
		name   string
		change func(routeReferenceFixture)
	}{
		{"UID replaced", func(f routeReferenceFixture) {
			f.route["metadata"].(routeReferenceJSON)["uid"] = routeReferenceTestUID(50)
		}},
		{"application annotation", func(f routeReferenceFixture) {
			f.route["metadata"].(routeReferenceJSON)["annotations"].(routeReferenceJSON)[routeApplicationAnnotation] = "iap-other"
		}},
		{"additional parent", func(f routeReferenceFixture) {
			spec := f.route["spec"].(routeReferenceJSON)
			spec["parentRefs"] = append(spec["parentRefs"].([]routeReferenceJSON), routeReferenceJSON{"name": "other"})
		}},
		{"cross-namespace backend", func(f routeReferenceFixture) {
			f.route["spec"].(routeReferenceJSON)["rules"].([]routeReferenceJSON)[0]["backendRefs"].([]routeReferenceJSON)[0]["namespace"] = "acct-2"
		}},
		{"Envoy TLS Backend", func(f routeReferenceFixture) {
			f.route["spec"].(routeReferenceJSON)["rules"].([]routeReferenceJSON)[0]["backendRefs"].([]routeReferenceJSON)[0]["kind"] = "Backend"
		}},
		{"request mirror", func(f routeReferenceFixture) {
			f.route["spec"].(routeReferenceJSON)["rules"].([]routeReferenceJSON)[0]["filters"] = []routeReferenceJSON{{"type": "RequestMirror"}}
		}},
		{"nondefault match", func(f routeReferenceFixture) {
			f.route["spec"].(routeReferenceJSON)["rules"].([]routeReferenceJSON)[0]["matches"] = []routeReferenceJSON{{"method": "GET"}}
		}},
		{"TLS certificate changed", func(f routeReferenceFixture) {
			f.gateway["spec"].(routeReferenceJSON)["listeners"].([]routeReferenceJSON)[0]["tls"].(routeReferenceJSON)["certificateRefs"].([]routeReferenceJSON)[0]["name"] = "another-cert"
		}},
		{"cross-namespace routes allowed", func(f routeReferenceFixture) {
			f.gateway["spec"].(routeReferenceJSON)["listeners"].([]routeReferenceJSON)[0]["allowedRoutes"].(routeReferenceJSON)["namespaces"] = routeReferenceJSON{"from": "All"}
		}},
		{"wrong controller", func(f routeReferenceFixture) {
			f.class["spec"].(routeReferenceJSON)["controllerName"] = "other.example.net/controller"
		}},
		{"unsupported backend Service protocol", func(f routeReferenceFixture) {
			f.service["spec"].(routeReferenceJSON)["ports"].([]routeReferenceJSON)[0]["protocol"] = "UDP"
		}},
		{"current definitive listener rejection", func(f routeReferenceFixture) {
			condition := f.route["status"].(routeReferenceJSON)["parents"].([]routeReferenceJSON)[0]["conditions"].([]routeReferenceJSON)[0]
			condition["status"], condition["reason"] = "False", "NotAllowedByListeners"
		}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			f := newRouteReferenceFixture()
			test.change(f)
			reader, _ := routeReferenceTestReader(t, f.objects(), nil)
			got, err := reader.Check(t.Context(), []RouteReferenceBinding{f.binding})
			if err != nil || !slices.Equal(got, []RouteReferenceState{RouteReferenceMismatch}) {
				t.Fatalf("expected a stable mismatch, got %v, %v", got, err)
			}
		})
	}
}

func TestRouteReferenceReaderRequiresCurrentStatusFromExactParent(t *testing.T) {
	cases := []struct {
		name   string
		change func(routeReferenceFixture)
	}{
		{"stale HTTPRoute generation", func(f routeReferenceFixture) {
			f.route["status"].(routeReferenceJSON)["parents"].([]routeReferenceJSON)[0]["conditions"].([]routeReferenceJSON)[0]["observedGeneration"] = 8
		}},
		{"other controller acknowledged same parent", func(f routeReferenceFixture) {
			f.route["status"].(routeReferenceJSON)["parents"].([]routeReferenceJSON)[0]["controllerName"] = "other.example.net/controller"
		}},
		{"parent status from different listener", func(f routeReferenceFixture) {
			f.route["status"].(routeReferenceJSON)["parents"].([]routeReferenceJSON)[0]["parentRef"].(routeReferenceJSON)["sectionName"] = "admin"
		}},
		{"ambiguous status for the same parent", func(f routeReferenceFixture) {
			status := f.route["status"].(routeReferenceJSON)
			parents := status["parents"].([]routeReferenceJSON)
			status["parents"] = append(parents, parents[0])
		}},
		{"current service still unresolved by Envoy", func(f routeReferenceFixture) {
			condition := f.route["status"].(routeReferenceJSON)["parents"].([]routeReferenceJSON)[0]["conditions"].([]routeReferenceJSON)[1]
			condition["status"], condition["reason"] = "False", "BackendNotFound"
		}},
		{"Gateway not programmed", func(f routeReferenceFixture) {
			f.gateway["status"].(routeReferenceJSON)["conditions"].([]routeReferenceJSON)[0]["status"] = "False"
		}},
		{"GatewayClass stale", func(f routeReferenceFixture) {
			f.class["status"].(routeReferenceJSON)["conditions"].([]routeReferenceJSON)[0]["observedGeneration"] = 1
		}},
		{"listener missing resolved refs", func(f routeReferenceFixture) {
			listener := f.gateway["status"].(routeReferenceJSON)["listeners"].([]routeReferenceJSON)[0]
			listener["conditions"] = routeReferenceTestConditions(5, "Programmed", "Accepted")
		}},
		{"listener accepted but route still absent", func(f routeReferenceFixture) {
			f.gateway["status"].(routeReferenceJSON)["listeners"].([]routeReferenceJSON)[0]["attachedRoutes"] = 0
		}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			f := newRouteReferenceFixture()
			test.change(f)
			reader, _ := routeReferenceTestReader(t, f.objects(), nil)
			got, err := reader.Check(t.Context(), []RouteReferenceBinding{f.binding})
			if err != nil || !slices.Equal(got, []RouteReferenceState{RouteReferenceUnavailable}) {
				t.Fatalf("expected unavailable, got %v, %v", got, err)
			}
		})
	}
}

func TestRouteReferenceReaderDistinguishesMissingFromAPIFailure(t *testing.T) {
	for _, code := range []int{http.StatusNotFound, http.StatusForbidden, http.StatusInternalServerError} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			f := newRouteReferenceFixture()
			replies := f.objects()
			resource := f.binding.resources().route
			replies[resource.path()] = routeReferenceReply{routeReferenceJSON{
				"kind": "Status", "apiVersion": "v1", "status": "Failure", "code": 404, "reason": "NotFound",
				"details": routeReferenceJSON{"group": routeGatewayGroup, "kind": "httproutes", "name": resource.name},
			}, code}
			reader, _ := routeReferenceTestReader(t, replies, nil)
			got, err := reader.Check(t.Context(), []RouteReferenceBinding{f.binding})
			if code == http.StatusNotFound {
				if err != nil || !slices.Equal(got, []RouteReferenceState{RouteReferenceMismatch}) {
					t.Fatalf("named missing resource not recognized: %v, %v", got, err)
				}
			} else if !errors.Is(err, ErrUnavailable) || got != nil {
				t.Fatalf("transport failure yielded a decision: %v, %v", got, err)
			}
		})
	}
	t.Run("404 names another object", func(t *testing.T) {
		f := newRouteReferenceFixture()
		replies := f.objects()
		replies[f.binding.resources().route.path()] = routeReferenceReply{routeReferenceJSON{
			"kind": "Status", "apiVersion": "v1", "status": "Failure", "code": 404, "reason": "NotFound",
			"details": routeReferenceJSON{"group": routeGatewayGroup, "kind": "httproutes", "name": "another"},
		}, http.StatusNotFound}
		reader, _ := routeReferenceTestReader(t, replies, nil)
		got, err := reader.Check(t.Context(), []RouteReferenceBinding{f.binding})
		if !errors.Is(err, ErrInvalidResponse) || got != nil {
			t.Fatalf("wrong named absence yielded a decision: %v, %v", got, err)
		}
	})
}

func TestRouteReferenceReaderRejectsABAAndSameVersionContradiction(t *testing.T) {
	for _, update := range []string{"new resourceVersion", "changed content at the same revision"} {
		t.Run(update, func(t *testing.T) {
			f, later := newRouteReferenceFixture(), newRouteReferenceFixture()
			if update == "new resourceVersion" {
				later.class["metadata"].(routeReferenceJSON)["resourceVersion"] = "opaque-abc"
			} else {
				later.class["spec"].(routeReferenceJSON)["controllerName"] = "other.example.net/controller"
			}
			reader, _ := routeReferenceTestReader(t, f.objects(), later.objects())
			got, err := reader.Check(t.Context(), []RouteReferenceBinding{f.binding})
			if !errors.Is(err, ErrUnavailable) || got != nil {
				t.Fatalf("changed object accepted: %v, %v", got, err)
			}
		})
	}
}

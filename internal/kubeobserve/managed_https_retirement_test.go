// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"
)

func TestManagedHTTPSHTTPRouteAbsenceRequiresAnExactKubernetesStatus(t *testing.T) {
	route := RouteReferenceObject{Namespace: "account-a", Name: "account-route", UID: routeReferenceTestUID(31)}
	const routePath = "/apis/gateway.networking.k8s.io/v1/namespaces/account-a/httproutes/account-route"
	const namespacePath = "/api/v1/namespaces/account-a"
	routeMissing := managedHTTPSMissingFixture("httproutes", route.Name, routeGatewayGroup)
	namespaceMissing := managedHTTPSMissingFixture("namespaces", route.Namespace, "")
	terminating := managedHTTPSObjectFixture("HTTPRoute", routeGatewayVersion, route.Namespace, route.Name, route.UID)
	terminating["metadata"].(map[string]any)["deletionTimestamp"] = "2026-12-22T00:00:00Z"
	for _, test := range []struct {
		name            string
		routeStatus     int
		routeBody       map[string]any
		namespaceStatus int
		namespaceBody   map[string]any
		absent          bool
		wantErr         error
	}{
		{name: "exact route missing", routeStatus: http.StatusNotFound, routeBody: routeMissing, absent: true},
		{name: "namespace missing", routeStatus: http.StatusNotFound, routeBody: namespaceMissing,
			namespaceStatus: http.StatusNotFound, namespaceBody: namespaceMissing, absent: true},
		{name: "namespace exists again", routeStatus: http.StatusNotFound, routeBody: namespaceMissing,
			namespaceStatus: http.StatusOK, namespaceBody: managedHTTPSObjectFixture("Namespace", "v1", "", route.Namespace, routeReferenceTestUID(39))},
		{name: "namespace GET denied", routeStatus: http.StatusNotFound, routeBody: namespaceMissing,
			namespaceStatus: http.StatusForbidden, namespaceBody: namespaceMissing, wantErr: ErrUnavailable},
		{name: "wrong namespace status", routeStatus: http.StatusNotFound, routeBody: managedHTTPSMissingFixture("namespaces", "other", ""),
			wantErr: ErrInvalidResponse},
		{name: "imprecise route status", routeStatus: http.StatusNotFound, routeBody: map[string]any{"reason": "NotFound"}, wantErr: ErrInvalidResponse},
		{name: "wrong route status", routeStatus: http.StatusNotFound, routeBody: managedHTTPSMissingFixture("httproutes", "other", routeGatewayGroup),
			wantErr: ErrInvalidResponse},
		{name: "wrong status group", routeStatus: http.StatusNotFound, routeBody: managedHTTPSMissingFixture("httproutes", route.Name, ""),
			wantErr: ErrInvalidResponse},
		{name: "not found JSON on wrong HTTP status", routeStatus: http.StatusOK, routeBody: routeMissing, wantErr: ErrInvalidResponse},
		{name: "route GET denied", routeStatus: http.StatusForbidden, routeBody: routeMissing, wantErr: ErrUnavailable},
		{name: "route backend unavailable", routeStatus: http.StatusServiceUnavailable, routeBody: routeMissing, wantErr: ErrUnavailable},
		{name: "same UID with new revision", routeStatus: http.StatusOK,
			routeBody: managedHTTPSObjectFixture("HTTPRoute", routeGatewayVersion, route.Namespace, route.Name, route.UID)},
		{name: "terminating route still exists", routeStatus: http.StatusOK, routeBody: terminating},
		{name: "replacement uses another UID", routeStatus: http.StatusOK,
			routeBody: managedHTTPSObjectFixture("HTTPRoute", routeGatewayVersion, route.Namespace, route.Name, routeReferenceTestUID(32))},
		{name: "route response belongs to another account", routeStatus: http.StatusOK,
			routeBody: managedHTTPSObjectFixture("HTTPRoute", routeGatewayVersion, "other-account", route.Name, route.UID), wantErr: ErrInvalidResponse},
	} {
		t.Run(test.name, func(t *testing.T) {
			var reads int
			observer := managedHTTPSRetirementObserver(t, time.Second, func(req *http.Request) (*http.Response, error) {
				reads++
				switch req.URL.Path {
				case routePath:
					return observationResponse(t, test.routeStatus, test.routeBody), nil
				case namespacePath:
					if test.namespaceStatus == 0 {
						t.Fatal("an inconclusive route response triggered a Namespace GET")
					}
					return observationResponse(t, test.namespaceStatus, test.namespaceBody), nil
				default:
					t.Fatalf("unexpected managed HTTPS GET %s", req.URL.Path)
					return nil, ErrUnavailable
				}
			})
			wantReads := 1
			if test.namespaceStatus != 0 {
				wantReads++
			}
			if absent, err := observer.HTTPRouteAbsent(t.Context(), route); absent != test.absent || !errors.Is(err, test.wantErr) || reads != wantReads {
				t.Fatalf("absence=%v error=%v reads=%d; want %v, %v and %d", absent, err, reads, test.absent, test.wantErr, wantReads)
			}
		})
	}
}

func TestManagedHTTPSHTTPRouteAbsenceRejectsTimeoutAndUnscopedInput(t *testing.T) {
	reads := 0
	observer := managedHTTPSRetirementObserver(t, 25*time.Millisecond, func(req *http.Request) (*http.Response, error) {
		reads++
		<-req.Context().Done()
		return nil, req.Context().Err()
	})
	route := RouteReferenceObject{Namespace: "account-a", Name: "route-a", UID: routeReferenceTestUID(31)}
	if absent, err := observer.HTTPRouteAbsent(t.Context(), route); absent || !errors.Is(err, context.DeadlineExceeded) || reads != 1 {
		t.Fatalf("timed-out GET returned absence=%v, reads=%d, err=%v", absent, reads, err)
	}
	route.Namespace = "../another-account"
	if absent, err := observer.HTTPRouteAbsent(t.Context(), route); absent || !errors.Is(err, ErrInvalidConfig) || reads != 1 {
		t.Fatalf("unscoped name triggered a GET or returned absence: %v, reads=%d, err=%v", absent, reads, err)
	}
}

func managedHTTPSRetirementObserver(t *testing.T, timeout time.Duration,
	respond func(*http.Request) (*http.Response, error),
) *ManagedHTTPSObserver {
	t.Helper()
	const host, token = "kube.retirement.test", "retirement-fixture-token"
	roots, _, _ := managedHTTPSLeaf(t, host)
	observer, err := NewManagedHTTPSObserver(RouteReferenceReaderConfig{
		Origin: "https://" + host, RootCAs: roots, Timeout: timeout,
		Credentials: func(context.Context) (string, error) { return token, nil },
	}, roots)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = observer.Close() })
	observer.api.Transport = managedHTTPSTestRoundTripper(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodGet || req.URL.Host != host || req.URL.Scheme != "https" || req.URL.RawQuery != "" ||
			req.Header.Get("Authorization") != "Bearer "+token || req.Header.Get("Cache-Control") != "no-cache, no-store" {
			t.Fatal("retirement read departed from the installed Kubernetes GET and credentials")
		}
		return respond(req)
	})
	return observer
}

func managedHTTPSMissingFixture(kind, name, group string) map[string]any {
	return map[string]any{
		"apiVersion": "v1", "kind": "Status", "status": "Failure", "reason": "NotFound", "code": http.StatusNotFound,
		"details": map[string]string{"kind": kind, "name": name, "group": group},
	}
}

func managedHTTPSObjectFixture(kind, version, namespace, name, uid string) map[string]any {
	return map[string]any{
		"apiVersion": version, "kind": kind,
		"metadata": map[string]any{"namespace": namespace, "name": name, "uid": uid, "resourceVersion": "recent", "generation": 12},
	}
}

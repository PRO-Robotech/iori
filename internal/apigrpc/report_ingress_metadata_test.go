// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apigrpc

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestPrivateIngressReservesProjectionMetadataNamespace(t *testing.T) {
	fixture := newProjectionMetadataLifecycleFixture(t)
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	ingress := &reportIngress{next: next}
	for _, target := range []string{
		ProjectionMetadataBeginPath,
		projectionMetadataLifecyclePrefix + "uninstalled",
		"/internal/v1/workload-observation/alias/../projection-metadata/begin",
		"/internal/v1/workload-observation/project%69on-metadata/begin",
	} {
		request := httptest.NewRequest(http.MethodPost, target, nil)
		reply := httptest.NewRecorder()
		ingress.ServeHTTP(reply, request)
		if reply.Code != http.StatusNotFound {
			t.Fatalf("uninstalled metadata route entered the gRPC transport: status %d", reply.Code)
		}
	}
	request := httptest.NewRequest(http.MethodGet, ProjectionMetadataBeginPath, nil)
	ingress.projectionMetadata = fixture.handler
	for _, test := range []struct {
		accepting bool
		status    int
	}{{false, http.StatusServiceUnavailable}, {true, http.StatusMethodNotAllowed}} {
		ingress.accepting = func() bool { return test.accepting }
		reply := httptest.NewRecorder()
		ingress.ServeHTTP(reply, request)
		if reply.Code != test.status {
			t.Fatalf("wrong lifecycle routing with admission %v: got %d, want %d", test.accepting, reply.Code, test.status)
		}
	}
}

func TestPrivateIngressBlocksProjectionURIOrSPKIFromOrdinaryRPC(t *testing.T) {
	fixture := newProjectionMetadataLifecycleFixture(t)
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	ingress := &reportIngress{next: next, projectionMetadata: fixture.handler}
	for _, test := range []struct {
		name     string
		otherURI bool
		otherKey bool
		blocked  bool
	}{
		{name: "enrolled", blocked: true},
		{name: "same SPKI different URI", otherURI: true, blocked: true},
		{name: "same URI different SPKI", otherKey: true, blocked: true},
		{name: "unrelated", otherURI: true, otherKey: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, ioriv1.InternalControllerService_GetTarget_FullMethodName, nil)
			cert := fixture.peer
			leaf := *fixture.peer.Leaf
			if test.otherURI {
				leaf.URIs = []*url.URL{{Scheme: "spiffe", Host: "site.test", Path: "/different"}}
			}
			if test.otherKey {
				leaf.RawSubjectPublicKeyInfo = []byte("different-signed-key")
			}
			cert.Leaf = &leaf
			request.TLS = fixture.state(cert)
			reply := httptest.NewRecorder()
			ingress.ServeHTTP(reply, request)
			if test.blocked && (reply.Code != http.StatusOK || reply.Header().Get("Grpc-Status") != "16") ||
				!test.blocked && reply.Code != http.StatusNoContent {
				t.Fatalf("wrong fallback admission: HTTP %d, gRPC %q", reply.Code, reply.Header().Get("Grpc-Status"))
			}
		})
	}
}

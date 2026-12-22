// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

const observationEmptyFixture = `{"version":1,"tenants":{},"routes":{},"revoked":{}}`

func TestObservationRegistryConfigMapNamedCAS(t *testing.T) {
	for _, explicitMutable := range []bool{false, true} {
		name := "default mutable"
		if explicitMutable {
			name = "explicitly mutable"
		}
		t.Run(name, func(t *testing.T) {
			document := observationMapFixture("rv-before", observationEmptyFixture)
			if explicitMutable {
				document["immutable"] = false
				document["binaryData"] = map[string]string{}
			}
			writes, reads := 0, 0
			const payload = `{"version":1,"tenants":{"fixture":{}},"routes":{},"revoked":{}}`
			client := observationClientFixture(t, func(req *http.Request) (*http.Response, error) {
				switch req.Method {
				case http.MethodGet:
					reads++
					if req.Body != nil {
						t.Fatal("GET contained a request body")
					}
					return observationResponse(t, http.StatusOK, document), nil
				case http.MethodPut:
					writes++
					if req.GetBody != nil || req.Header.Get("Content-Type") != "application/json" {
						t.Fatal("PUT is replayable or missing its JSON content type")
					}
					var submitted map[string]any
					if err := json.NewDecoder(req.Body).Decode(&submitted); err != nil {
						t.Fatal(err)
					}
					expected := observationMapFixture("rv-before", payload)
					if explicitMutable {
						expected["immutable"] = false
						expected["binaryData"] = map[string]any{}
					}
					if !reflect.DeepEqual(expected, submitted) {
						t.Fatalf("CAS sent other changes: %+v", submitted)
					}
					submitted["metadata"].(map[string]any)["resourceVersion"] = "rv-after"
					return observationResponse(t, http.StatusOK, submitted), nil
				default:
					t.Fatalf("unexpected Kubernetes method %s", req.Method)
					return nil, ErrUnavailable
				}
			})
			read, err := client.Read(t.Context())
			if err != nil || read.JSON != observationEmptyFixture || read.ResourceVersion != "rv-before" {
				t.Fatalf("read = %+v, %v", read, err)
			}
			if err := client.CompareAndSwap(t.Context(), read, read.JSON); err != nil {
				t.Fatal(err)
			}
			if err := client.CompareAndSwap(t.Context(), read, payload); err != nil {
				t.Fatal(err)
			}
			if reads != 1 || writes != 1 {
				t.Fatalf("reads=%d, writes=%d", reads, writes)
			}
		})
	}
}

func TestObservationRegistryConfigMapRejectsUntrustedReads(t *testing.T) {
	for _, tc := range []struct {
		name   string
		edit   func(map[string]any, map[string]any)
		status int
		want   error
	}{
		{name: "wrong resource", edit: func(o, _ map[string]any) { o["kind"] = "Secret" }},
		{name: "wrong API", edit: func(o, _ map[string]any) { o["apiVersion"] = "v2" }},
		{name: "incorrect name", edit: func(_, m map[string]any) { m["name"] = "other" }},
		{name: "incorrect namespace", edit: func(_, m map[string]any) { m["namespace"] = "other" }},
		{name: "replacement UID", edit: func(_, m map[string]any) { m["uid"] = routeReferenceTestUID(996) }},
		{name: "missing version", edit: func(_, m map[string]any) { delete(m, "resourceVersion") }},
		{name: "terminating", edit: func(_, m map[string]any) { m["deletionTimestamp"] = "2026-12-19T00:00:00Z" }},
		{name: "immutable", edit: func(o, _ map[string]any) { o["immutable"] = true }},
		{name: "uninitialized data", edit: func(o, _ map[string]any) { delete(o, "data") }},
		{name: "additional data", edit: func(o, _ map[string]any) { o["data"].(map[string]any)["side.json"] = "{}" }},
		{name: "binary data", edit: func(o, _ map[string]any) { o["binaryData"] = map[string]string{"other": "YQ=="} }},
		{name: "wrong Helm ownership", edit: func(_, m map[string]any) { m["labels"] = map[string]string{} }},
		{name: "foreign owner reference", edit: func(_, m map[string]any) { m["ownerReferences"] = []any{map[string]any{"kind": "Pod"}} }},
		{name: "forbidden", status: http.StatusForbidden, want: ErrUnavailable},
		{name: "not found", status: http.StatusNotFound, want: ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			client := observationClientFixture(t, func(req *http.Request) (*http.Response, error) {
				calls++
				if req.Method != http.MethodGet {
					t.Fatalf("unexpected method %s", req.Method)
				}
				document := observationMapFixture("rv-before", observationEmptyFixture)
				if tc.edit != nil {
					tc.edit(document, document["metadata"].(map[string]any))
				}
				status := tc.status
				if status == 0 {
					status = http.StatusOK
				}
				return observationResponse(t, status, document), nil
			})
			want := tc.want
			if want == nil {
				want = ErrInvalidResponse
			}
			if record, err := client.Read(t.Context()); !errors.Is(err, want) || record.UID != "" || calls != 1 {
				t.Fatalf("record = %+v, err = %v, calls = %d", record, err, calls)
			}
		})
	}
}

func TestObservationRegistryConfigMapRequiresExactWriteResponse(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   map[string]any
		want   error
	}{
		{"conflict", http.StatusConflict, observationStatusFixture(ObservationRegistryName), ErrObservationRegistryConflict},
		{"foreign conflict", http.StatusConflict, observationStatusFixture("other"), ErrInvalidResponse},
		{"unverified conflict", http.StatusConflict, map[string]any{"reason": "Conflict"}, ErrInvalidResponse},
		{"forbidden", http.StatusForbidden, nil, ErrUnavailable},
		{"stale version", http.StatusOK, observationMapFixture("rv-before", "updated"), ErrInvalidResponse},
		{"different data", http.StatusOK, observationMapFixture("rv-after", "substituted"), ErrInvalidResponse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads, writes := 0, 0
			client := observationClientFixture(t, func(req *http.Request) (*http.Response, error) {
				if req.Method == http.MethodGet {
					reads++
					return observationResponse(t, http.StatusOK, observationMapFixture("rv-before", observationEmptyFixture)), nil
				}
				if req.Method != http.MethodPut {
					t.Fatalf("unexpected method %s", req.Method)
				}
				writes++
				return observationResponse(t, tc.status, tc.body), nil
			})
			before, err := client.Read(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if err := client.CompareAndSwap(t.Context(), before, "updated"); !errors.Is(err, tc.want) || reads != 1 || writes != 1 {
				t.Fatalf("err=%v, reads=%d, writes=%d", err, reads, writes)
			}
		})
	}
}

func TestObservationRegistryConfigMapRejectsDuplicateJSON(t *testing.T) {
	raw, err := json.Marshal(observationMapFixture("rv-before", observationEmptyFixture))
	if err != nil {
		t.Fatal(err)
	}
	duplicate := strings.Replace(string(raw), `"resourceVersion":"rv-before"`, `"resourceVersion":"old","resourceVersion":"rv-before"`, 1)
	client := observationClientFixture(t, func(*http.Request) (*http.Response, error) {
		return managedTrafficResponse([]byte(duplicate)), nil
	})
	if _, err := client.Read(t.Context()); !errors.Is(err, ErrInvalidResponse) {
		t.Fatalf("duplicate resourceVersion accepted: %v", err)
	}
}

func TestMetricsRegistryClientChecksHelmOwnerAndExactCASIdentity(t *testing.T) {
	const release, payload = "iori-site", `{"version":1,"tenants":{},"routes":{},"revoked":{}}` + "\n"
	const token = "metrics-registry-fixture"
	for _, test := range []struct {
		name         string
		foreignOwner bool
		replacement  bool
		conflict     string
		want         error
	}{
		{name: "expected owner and placement"},
		{name: "foreign Helm release", foreignOwner: true, want: ErrInvalidResponse},
		{name: "replacement in write response", replacement: true, want: ErrInvalidResponse},
		{name: "destination conflict", conflict: MetricsRegistryName, want: ErrObservationRegistryConflict},
		{name: "source conflict", conflict: ObservationRegistryName, want: ErrInvalidResponse},
	} {
		t.Run(test.name, func(t *testing.T) {
			roots, _, _ := managedHTTPSLeaf(t, "kube.registry.test")
			client, err := NewMetricsRegistryClient(RouteReferenceReaderConfig{
				Origin: "https://kube.registry.test", RootCAs: roots, Timeout: time.Second,
				Credentials: func(context.Context) (string, error) { return token, nil },
			}, release)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = client.Close() })
			gets, puts := 0, 0
			client.client.Transport = managedHTTPSTestRoundTripper(func(req *http.Request) (*http.Response, error) {
				if req.URL.Scheme != "https" || req.URL.Host != "kube.registry.test" || req.URL.EscapedPath() != metricsRegistryPath ||
					req.URL.RawQuery != "" || req.Header.Get("Authorization") != "Bearer "+token {
					t.Fatalf("request sent outside the installed metrics ConfigMap: %s", req.URL)
				}
				switch req.Method {
				case http.MethodGet:
					gets++
					response := observationMapFixture("before", observationEmptyFixture)
					meta := response["metadata"].(map[string]any)
					meta["namespace"], meta["name"] = MetricsRegistryNamespace, MetricsRegistryName
					owner := release
					if test.foreignOwner {
						owner = "foreign-helm"
					}
					meta["annotations"] = map[string]any{"meta.helm.sh/release-name": owner, "meta.helm.sh/release-namespace": MetricsRegistryNamespace}
					return observationResponse(t, http.StatusOK, response), nil
				case http.MethodPut:
					puts++
					var submitted map[string]any
					if err := json.NewDecoder(req.Body).Decode(&submitted); err != nil {
						t.Fatal(err)
					}
					meta := submitted["metadata"].(map[string]any)
					if meta["uid"] != routeReferenceTestUID(995) || meta["resourceVersion"] != "before" ||
						submitted["data"].(map[string]any)[ObservationRegistryKey] != payload {
						t.Fatal("CAS did not carry the exact read UID, resourceVersion and submitted data")
					}
					if test.conflict != "" {
						return observationResponse(t, http.StatusConflict, observationStatusFixture(test.conflict)), nil
					}
					meta["resourceVersion"] = "after"
					if test.replacement {
						meta["uid"] = routeReferenceTestUID(996)
					}
					return observationResponse(t, http.StatusOK, submitted), nil
				default:
					t.Fatalf("unexpected method %s", req.Method)
					return nil, ErrUnavailable
				}
			})
			before, err := client.Read(t.Context())
			if test.foreignOwner {
				if !errors.Is(err, test.want) || gets != 1 || puts != 0 {
					t.Fatalf("foreign owner accepted: %v", err)
				}
				return
			}
			if err != nil || before.UID != UID(routeReferenceTestUID(995)) {
				t.Fatalf("installed destination UID missing: %+v, %v", before, err)
			}
			if err := client.CompareAndSwap(t.Context(), before, payload); !errors.Is(err, test.want) || gets != 1 || puts != 1 {
				t.Fatalf("destination CAS returned %v, want %v, gets/puts %d/%d", err, test.want, gets, puts)
			}
		})
	}
}

func observationClientFixture(t *testing.T, respond func(*http.Request) (*http.Response, error)) *ObservationRegistryClient {
	t.Helper()
	roots, _, _ := managedHTTPSLeaf(t, "kube.registry.test")
	client, err := NewObservationRegistryClient(RouteReferenceReaderConfig{
		Origin: "https://kube.registry.test", RootCAs: roots, Timeout: time.Second,
		Credentials: func(context.Context) (string, error) { return "registry-fixture-token", nil },
	}, UID(routeReferenceTestUID(995)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	client.client.Transport = managedHTTPSTestRoundTripper(func(req *http.Request) (*http.Response, error) {
		if req.URL.Scheme != "https" || req.URL.Host != "kube.registry.test" || req.URL.EscapedPath() != observationRegistryPath ||
			req.URL.RawQuery != "" || req.Header.Get("Authorization") != "Bearer registry-fixture-token" ||
			req.Header.Get("Cache-Control") != "no-cache, no-store" || req.Header.Get("Accept") != "application/json" {
			t.Fatal("request lost the pinned Kubernetes API address, method scope or credential")
		}
		return respond(req)
	})
	return client
}

func observationMapFixture(version, data string) map[string]any {
	return map[string]any{
		"kind": "ConfigMap", "apiVersion": "v1",
		"data": map[string]any{ObservationRegistryKey: data},
		"metadata": map[string]any{
			"name": ObservationRegistryName, "namespace": ObservationRegistryNamespace, "uid": routeReferenceTestUID(995),
			"resourceVersion": version, "creationTimestamp": "2026-12-19T00:00:00Z",
			"labels":        map[string]any{"app.kubernetes.io/managed-by": "Helm", "app.kubernetes.io/instance": "obs"},
			"annotations":   map[string]any{"meta.helm.sh/release-name": "obs", "meta.helm.sh/release-namespace": ObservationRegistryNamespace},
			"managedFields": []any{map[string]any{"manager": "helm"}},
		},
	}
}

func observationStatusFixture(name string) map[string]any {
	return map[string]any{
		"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "Conflict", "code": http.StatusConflict,
		"details": map[string]string{"kind": "configmaps", "name": name},
	}
}

func observationResponse(t *testing.T, status int, document map[string]any) *http.Response {
	t.Helper()
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Response{
		StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(bytes.NewReader(raw)), ContentLength: int64(len(raw)),
	}
}

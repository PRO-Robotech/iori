// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

const (
	testFenceGateOpen          = "open-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testFenceGateClosed        = "closed-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	testFenceCommand           = "cmd-cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	testFencePreviousCommand   = "cmd-dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	workloadFenceNamespacePath = "/api/v1/namespaces/account-a"
	workloadFenceDeployPath    = "/apis/apps/v1/namespaces/account-a/deployments/worker"
	workloadFenceNamespace     = `{"kind":"Namespace","apiVersion":"v1","metadata":{"name":"account-a","uid":"namespace-a","resourceVersion":"17"}}`
	workloadFencePriorTemplate = `{"metadata":{"labels":{"app":"worker"}},"spec":{"containers":[{"name":"worker","image":"private.example/worker@sha256:def"}]}}`
	workloadFenceTemplate      = `{"metadata":{"labels":{"app":"worker"}},"spec":{"containers":[{"name":"worker","image":"private.example/worker@sha256:abc"}]}}`
	workloadFenceInitial       = `{
	  "kind":"Deployment","apiVersion":"apps/v1",
	  "metadata":{"name":"worker","namespace":"account-a","uid":"deployment-a","resourceVersion":"31",
	    "annotations":{"iori.pro-robotech.io/workload-gate":"` + testFenceGateOpen + `","iori.pro-robotech.io/workload-command":"` + testFencePreviousCommand + `"},
	    "labels":{"iori.example/component":"worker"},"deletionTimestamp":null},
	  "spec":{"replicas":1,"template":` + workloadFencePriorTemplate + `}
	}`
)

type expectedFenceOperation struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value"`
}

func TestWorkloadFenceExactReadAndAtomicPatch(t *testing.T) {
	for _, gateOnly := range []bool{false, true} {
		name := "workload"
		if gateOnly {
			name = "gate only"
		}
		t.Run(name, func(t *testing.T) {
			plan := testWorkloadFencePatch()
			expected := []expectedFenceOperation{
				{Op: "test", Path: "/metadata/uid", Value: "deployment-a"},
				{Op: "test", Path: "/metadata/resourceVersion", Value: "31"},
				{Op: "test", Path: "/metadata/annotations/iori.pro-robotech.io~1workload-gate", Value: testFenceGateOpen},
				{Op: "test", Path: "/metadata/annotations/iori.pro-robotech.io~1workload-command", Value: testFencePreviousCommand},
			}
			if gateOnly {
				plan.Gate, plan.Command, plan.Workload = testFenceGateClosed, testFencePreviousCommand, nil
				expected = append(expected, expectedFenceOperation{
					Op: "replace", Path: "/metadata/annotations/iori.pro-robotech.io~1workload-gate", Value: testFenceGateClosed,
				})
			} else {
				expected = append(expected,
					expectedFenceOperation{Op: "replace", Path: "/spec/replicas", Value: int32(2)},
					expectedFenceOperation{Op: "replace", Path: "/spec/template", Value: json.RawMessage(workloadFenceTemplate)},
					expectedFenceOperation{Op: "replace", Path: "/metadata/annotations/iori.pro-robotech.io~1workload-command", Value: testFenceCommand},
				)
			}
			expectedBytes, err := json.Marshal(expected)
			if err != nil {
				t.Fatal(err)
			}

			var count atomic.Int32
			backend := newTestWorkloadFence(t, func(w http.ResponseWriter, r *http.Request) {
				if serveWorkloadFenceRead(t, w, r, workloadFenceInitial) {
					return
				}
				count.Add(1)
				checkWorkloadFenceRequest(t, r, http.MethodPatch, workloadFenceDeployPath)
				if r.Header.Get("Content-Type") != "application/json-patch+json" {
					t.Errorf("expected JSON Patch Content-Type, got %q", r.Header.Get("Content-Type"))
				}
				raw, err := io.ReadAll(r.Body)
				if err != nil || string(raw) != string(expectedBytes) {
					t.Errorf("patch = %s, want %s (error %v)", raw, expectedBytes, err)
				}
				writeJSON(w, workloadFenceApplied(plan))
			})
			got, err := backend.Read(t.Context())
			if err != nil || got != plan.Before {
				t.Fatalf("Read() = %#v, %v, want %#v", got, err, plan.Before)
			}
			if err := backend.Apply(t.Context(), plan); err != nil || count.Load() != 1 {
				t.Fatalf("Apply() = %v, calls = %d", err, count.Load())
			}
		})
	}
}

func TestWorkloadFenceRegistersExactPatchCredentialAndReleases(t *testing.T) {
	for _, tc := range []struct {
		name string
		code int
		want error
	}{
		{"accepted", http.StatusOK, nil},
		{"native conflict", http.StatusConflict, workloadfence.ErrStale},
		{"lost response", 0, workloadfence.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			credential, actor := workloadUpdateCredential()
			plan := testWorkloadFencePatch()
			body, err := encodeWorkloadFencePatch(plan)
			if err != nil {
				t.Fatal(err)
			}
			var reads, dispatches, patches, registered, released atomic.Int32
			_, cfg := testReader(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer "+credential {
					t.Error("Kubernetes read or PATCH used a different credential")
				}
				switch {
				case r.Method == http.MethodGet && r.URL.Path == workloadFenceNamespacePath:
					reads.Add(1)
					writeJSON(w, workloadFenceNamespace)
				case r.Method == http.MethodGet && r.URL.Path == workloadFenceDeployPath:
					reads.Add(1)
					writeJSON(w, workloadFenceInitial)
				case r.Method == http.MethodPatch && r.URL.Path == workloadFenceDeployPath:
					patches.Add(1)
					if registered.Load() != 1 || released.Load() != 0 {
						t.Error("exact dispatch was not registered during PATCH")
					}
					manager, _, _ := strings.Cut(r.UserAgent(), "/")
					got, err := io.ReadAll(r.Body)
					if err != nil || string(got) != string(body) || r.URL.RawQuery != "" || manager != WorkloadUpdateFieldManager {
						t.Error("Kubernetes PATCH changed after registration")
					}
					switch tc.code {
					case http.StatusOK:
						writeJSON(w, workloadFenceApplied(plan))
					case http.StatusConflict:
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(tc.code)
						_, _ = io.WriteString(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Conflict","code":409}`)
					default:
						panic(http.ErrAbortHandler)
					}
				default:
					t.Errorf("unexpected Kubernetes request %s %s", r.Method, r.URL)
					http.NotFound(w, r)
				}
			}, func(cfg *Config) {
				cfg.Credentials = func(context.Context) (string, error) {
					dispatches.Add(1)
					return credential, nil
				}
			})
			backend, err := NewWorkloadFence(WorkloadFenceConfig{Config: cfg, Object: plan.Before.Object,
				BeginUpdate: func(_ context.Context, got workloadfence.Patch, writer PreparedWorkloadCreateActor) (func(), error) {
					registered.Add(1)
					if got.Before != plan.Before || got.Gate != plan.Gate || got.Command != plan.Command ||
						got.Workload == nil || got.Workload.Replicas != plan.Workload.Replicas ||
						string(got.Workload.Template) != string(plan.Workload.Template) || writer != actor || reads.Load() != 3 {
						t.Fatal("registration did not contain the exact reserved effect and projected actor")
					}
					// A registration callback cannot mutate the original effect or the outgoing PATCH.
					got.Workload.Template[0] = '['
					return func() { released.Add(1) }, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := backend.Apply(t.Context(), plan); !errors.Is(err, tc.want) || patches.Load() != 1 || dispatches.Load() != 1 ||
				registered.Load() != 1 || released.Load() != 1 || string(plan.Workload.Template) != workloadFenceTemplate {
				t.Fatalf("Apply = %v, PATCH = %d, credentials = %d, registrations = %d, releases = %d",
					err, patches.Load(), dispatches.Load(), registered.Load(), released.Load())
			}
		})
	}
}

func TestWorkloadFenceDoesNotDispatchWithoutUpdateRegistration(t *testing.T) {
	for _, mode := range []string{"invalid credential", "registration failure", "missing release", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			credential, _ := workloadUpdateCredential()
			if mode == "invalid credential" {
				credential = "test-reader"
			}
			var registered, released int
			_, cfg := testReader(t, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == workloadFenceNamespacePath:
					writeJSON(w, workloadFenceNamespace)
				case r.Method == http.MethodGet && r.URL.Path == workloadFenceDeployPath:
					writeJSON(w, workloadFenceInitial)
				default:
					t.Errorf("Kubernetes received %s without successful registration", r.Method)
					http.NotFound(w, r)
				}
			}, func(cfg *Config) { cfg.Credentials = func(context.Context) (string, error) { return credential, nil } })
			plan := testWorkloadFencePatch()
			backend, err := NewWorkloadFence(WorkloadFenceConfig{Config: cfg, Object: plan.Before.Object,
				BeginUpdate: func(context.Context, workloadfence.Patch, PreparedWorkloadCreateActor) (func(), error) {
					registered++
					release := func() { released++ }
					switch mode {
					case "registration failure":
						return release, errors.New("registration rejected")
					case "missing release":
						return nil, nil
					case "canceled":
						cancel()
					}
					return release, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			wantRegistered, wantReleased := 1, 1
			if mode == "invalid credential" {
				wantRegistered = 0
			}
			if mode == "invalid credential" || mode == "missing release" {
				wantReleased = 0
			}
			if err := backend.Apply(ctx, plan); !errors.Is(err, workloadfence.ErrUnavailable) || registered != wantRegistered || released != wantReleased {
				t.Fatalf("Apply = %v, registrations = %d, releases = %d", err, registered, released)
			}
		})
	}
}

func workloadUpdateCredential() (string, PreparedWorkloadCreateActor) {
	const payload = `{"sub":"system:serviceaccount:iori-system:controller","jti":"33112233-4455-4677-8899-aabbccddeeff",` +
		`"kubernetes.io":{"namespace":"iori-system","serviceaccount":{"name":"controller","uid":"11112233-4455-4677-8899-aabbccddeeff"},` +
		`"pod":{"name":"controller-775f","uid":"22112233-4455-4677-8899-aabbccddeeff"}}}`
	return "test." + base64.RawURLEncoding.EncodeToString([]byte(payload)) + ".signature", PreparedWorkloadCreateActor{
		Username: "system:serviceaccount:iori-system:controller", Namespace: "iori-system", ServiceAccount: "controller",
		UID: "11112233-4455-4677-8899-aabbccddeeff", PodName: "controller-775f", PodUID: "22112233-4455-4677-8899-aabbccddeeff",
		CredentialID: "JTI=33112233-4455-4677-8899-aabbccddeeff",
	}
}

func TestWorkloadFenceRejectsUnboundObjectBeforeMutation(t *testing.T) {
	for _, tc := range []struct {
		name      string
		namespace string
		object    string
		mutate    func(*workloadfence.Patch)
		want      error
	}{
		{name: "namespace replaced", namespace: strings.Replace(workloadFenceNamespace, "namespace-a", "namespace-b", 1)},
		{name: "Deployment replaced", object: strings.Replace(workloadFenceInitial, "deployment-a", "deployment-b", 1)},
		{name: "Deployment outside scope", object: strings.Replace(workloadFenceInitial, `"iori.example/component":"worker"`, `"iori.example/component":"other"`, 1)},
		{name: "missing command marker", object: strings.Replace(workloadFenceInitial, `,"iori.pro-robotech.io/workload-command":"`+testFencePreviousCommand+`"`, "", 1)},
		{name: "duplicate gate marker", object: strings.Replace(workloadFenceInitial, `"iori.pro-robotech.io/workload-gate":"`+testFenceGateOpen+`"`, `"iori.pro-robotech.io/workload-gate":"`+testFenceGateClosed+`","iori.pro-robotech.io/workload-gate":"`+testFenceGateOpen+`"`, 1)},
		{name: "terminating Deployment", object: strings.Replace(workloadFenceInitial, `"deletionTimestamp":null`, `"deletionTimestamp":"2026-12-05T12:00:00Z"`, 1)},
		{name: "changes outside installed target", mutate: func(plan *workloadfence.Patch) { plan.Before.Object.Name = "neighbor" }},
		{name: "changes both gate and workload", mutate: func(plan *workloadfence.Patch) { plan.Gate = testFenceGateClosed }},
		{name: "malformed pod template", mutate: func(plan *workloadfence.Patch) { plan.Workload.Template = json.RawMessage(`{"spec":null}`) }},
		{name: "same version with inconsistent marker", object: strings.Replace(workloadFenceInitial, testFenceGateOpen, testFenceGateClosed, 1), want: workloadfence.ErrUnavailable},
		{name: "stale version", object: strings.Replace(workloadFenceInitial, `"31"`, `"32"`, 1), want: workloadfence.ErrStale},
	} {
		t.Run(tc.name, func(t *testing.T) {
			backend := newTestWorkloadFence(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet && r.URL.Path == workloadFenceNamespacePath && tc.namespace != "" {
					writeJSON(w, tc.namespace)
					return
				}
				body := workloadFenceInitial
				if tc.object != "" {
					body = tc.object
				}
				if !serveWorkloadFenceRead(t, w, r, body) {
					t.Errorf("unexpected mutation at %s", r.URL.Path)
					http.Error(w, "unexpected mutation", http.StatusInternalServerError)
				}
			})
			plan := testWorkloadFencePatch()
			if tc.mutate != nil {
				tc.mutate(&plan)
			}
			if err := backend.Apply(t.Context(), plan); err == nil || (tc.want != nil && !errors.Is(err, tc.want)) {
				t.Fatalf("Apply() = %v, expected refusal %v", err, tc.want)
			}
		})
	}
}

func TestWorkloadFenceFailedResponsesRequireReadback(t *testing.T) {
	const invalid = `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Invalid","code":422}`
	const conflict = `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Conflict","code":409}`
	plan := testWorkloadFencePatch()
	recovered := plan.Before
	recovered.Command, recovered.ResourceVersion = plan.Command, "32"
	for _, tc := range []struct {
		name        string
		httpStatus  int
		response    string
		lost        bool
		applied     bool
		expectStale bool
	}{
		{name: "native precondition rejected", httpStatus: http.StatusUnprocessableEntity, response: invalid, expectStale: true},
		{name: "native update conflict", httpStatus: http.StatusConflict, response: conflict, expectStale: true},
		{name: "lookalike rejection", httpStatus: http.StatusUnprocessableEntity, response: conflict},
		{name: "API unavailable", httpStatus: http.StatusServiceUnavailable},
		{name: "success with wrong command", httpStatus: http.StatusOK, response: strings.Replace(workloadFenceApplied(plan), plan.Command, "other", 1)},
		{name: "success with wrong replicas", httpStatus: http.StatusOK, response: strings.Replace(workloadFenceApplied(plan), `"replicas":2`, `"replicas":3`, 1)},
		{name: "success with same resourceVersion", httpStatus: http.StatusOK, response: strings.Replace(workloadFenceApplied(plan), `"32"`, `"31"`, 1)},
		{name: "committed response lost", lost: true, applied: true},
		{name: "unresolved response lost", lost: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var count atomic.Int32
			var committed atomic.Bool
			backend := newTestWorkloadFence(t, func(w http.ResponseWriter, r *http.Request) {
				current := workloadFenceInitial
				if committed.Load() {
					current = workloadFenceApplied(plan)
				}
				if serveWorkloadFenceRead(t, w, r, current) {
					return
				}
				count.Add(1)
				checkWorkloadFenceRequest(t, r, http.MethodPatch, workloadFenceDeployPath)
				if tc.lost {
					committed.Store(tc.applied)
					panic(http.ErrAbortHandler)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.httpStatus)
				_, _ = w.Write([]byte(tc.response))
			})
			err := backend.Apply(t.Context(), plan)
			if (tc.expectStale && !errors.Is(err, workloadfence.ErrStale)) ||
				(!tc.expectStale && !errors.Is(err, workloadfence.ErrUnavailable)) {
				t.Fatalf("Apply() = %v, want stale = %v", err, tc.expectStale)
			}
			want := plan.Before
			if tc.applied {
				want = recovered
			}
			got, err := backend.Read(t.Context())
			if err != nil || got != want || count.Load() != 1 {
				t.Fatalf("Read() = %#v, %v, want %#v, PATCH requests = %d", got, err, want, count.Load())
			}
		})
	}
}

func testWorkloadFencePatch() workloadfence.Patch {
	return workloadfence.Patch{
		Before: workloadfence.ObjectState{
			Object: workloadfence.Object{
				ClusterID: "cluster-a", Namespace: "account-a", NamespaceUID: "namespace-a", Name: "worker", UID: "deployment-a",
			},
			ResourceVersion: "31", Gate: testFenceGateOpen, Command: testFencePreviousCommand,
		},
		Gate: testFenceGateOpen, Command: testFenceCommand,
		Workload: &workloadfence.WorkloadChange{Replicas: 2, Template: json.RawMessage(workloadFenceTemplate)},
	}
}

func newTestWorkloadFence(t *testing.T, handler http.HandlerFunc) *WorkloadFence {
	t.Helper()
	_, config := testReader(t, handler, nil)
	backend, err := NewWorkloadFence(WorkloadFenceConfig{Config: config, Object: testWorkloadFencePatch().Before.Object})
	if err != nil {
		t.Fatal(err)
	}
	return backend
}

func workloadFenceApplied(plan workloadfence.Patch) string {
	raw := strings.NewReplacer(
		`"31"`, `"32"`, `"`+testFenceGateOpen+`"`, `"`+plan.Gate+`"`, `"`+testFencePreviousCommand+`"`, `"`+plan.Command+`"`,
	).Replace(workloadFenceInitial)
	if plan.Workload != nil {
		raw = strings.NewReplacer(`"replicas":1`, `"replicas":2`, workloadFencePriorTemplate, workloadFenceTemplate).Replace(raw)
	}
	return raw
}

func serveWorkloadFenceRead(t *testing.T, w http.ResponseWriter, r *http.Request, deployment string) bool {
	t.Helper()
	if r.Method != http.MethodGet {
		return false
	}
	switch r.URL.Path {
	case workloadFenceNamespacePath:
		checkWorkloadFenceRequest(t, r, http.MethodGet, workloadFenceNamespacePath)
		writeJSON(w, workloadFenceNamespace)
	case workloadFenceDeployPath:
		checkWorkloadFenceRequest(t, r, http.MethodGet, workloadFenceDeployPath)
		writeJSON(w, deployment)
	default:
		t.Errorf("unexpected read at %s", r.URL.Path)
		http.NotFound(w, r)
	}
	return true
}

func checkWorkloadFenceRequest(t *testing.T, r *http.Request, method, path string) {
	t.Helper()
	if r.Method != method || r.URL.Path != path || r.URL.RawQuery != "" ||
		r.Header.Get("Authorization") != "Bearer test-reader" || r.Header.Get("Accept") != "application/json" ||
		r.Header.Get("Cache-Control") != "no-cache, no-store" {
		t.Errorf("unexpected Kubernetes request %s %s", r.Method, r.URL)
	}
}

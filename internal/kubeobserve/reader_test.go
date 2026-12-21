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
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	initialVersion = "list-009"
	selectKey      = "iori.example/component"
	selectValue    = "worker"
	fixturePod     = `{
	  "metadata":{"name":"worker-a","namespace":"account-a","uid":"uid-a","resourceVersion":"pod-004",
	    "labels":{"iori.example/component":"worker","track":"","other":"not-projected"},
	    "annotations":{"example.com/private":"annotation-value"},
	    "ownerReferences":[{"apiVersion":"apps/v1","kind":"ReplicaSet","name":"worker-75d7498d78","uid":"owner-uuid","controller":true,"blockOwnerDeletion":true}],
	    "deletionTimestamp":null},
	  "spec":{"nodeName":"k3s-agent-1","serviceAccountName":"app-a","containers":[{"name":"worker","env":[{"name":"PRIVATE_DATA","value":"sample-sensitive-value"}]}]},
	  "status":{"phase":"Running","conditions":[{"type":"Initialized","status":"True"},{"type":"Ready","status":"True"}],
	    "containerStatuses":[{"name":"worker","state":{"running":{"startedAt":"2026-12-01T10:30:00Z"}},"ready":true,
	      "image":"registry.example/worker:fixed","imageID":"registry.example/worker@sha256:config-digest","containerID":"containerd://running-id","restartCount":2}],
	    "initContainerStatuses":[{"name":"vault-init","state":{"terminated":{"exitCode":0,"message":"private-termination-message"}},"ready":true,
	      "image":"registry.example/vault:fixed","imageID":"sha256:vault-config","containerID":"containerd://init-id","restartCount":0}],
	    "ephemeralContainerStatuses":[{"name":"unprojected-debug-container"}]}}
`
)

func TestListPreservesPodProjectionAndSnapshotAcrossEmptyPage(t *testing.T) {
	const firstToken, lastToken = `opaque+one/=`, `opaque?another&key=value`
	pendingPod := `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"worker-b","namespace":"account-a","uid":"uid-b","resourceVersion":"pod-007",
		"deletionTimestamp":"2026-12-02T15:30:00Z","labels":{"iori.example/component":"worker","track":""}},"spec":{},"status":{"phase":"Pending"}}`
	var calls, credentials atomic.Int32
	reader, cfg := testReader(t, func(w http.ResponseWriter, r *http.Request) {
		call := int(calls.Add(1))
		if call > 3 {
			t.Errorf("unexpected page %d", call)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		wantContinuation := []string{"", firstToken, lastToken}[call-1]
		query := r.URL.Query()
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/namespaces/account-a/pods" ||
			query.Get("labelSelector") != "iori.example/component=worker,track=" || query.Get("limit") != "64" ||
			query.Get("continue") != wantContinuation || query.Has("resourceVersion") || query.Has("resourceVersionMatch") ||
			(wantContinuation == "" && query.Has("continue")) ||
			r.Header.Get("Authorization") != "Bearer test-reader-1" || r.Header.Get("Accept") != "application/json" {
			t.Error("request escaped the installed Pod LIST scope")
		}
		reply := []string{listBody(initialVersion, firstToken, fixturePod), listBody(initialVersion, lastToken),
			listBody(initialVersion, "", pendingPod)}[call-1]
		writeJSON(w, reply)
	}, func(cfg *Config) {
		cfg.MatchLabels["track"] = ""
		cfg.Credentials = func(context.Context) (string, error) {
			return fmt.Sprintf("test-reader-%d", credentials.Add(1)), nil
		}
	})
	cfg.MatchLabels[selectKey] = "mutated"
	delete(cfg.MatchLabels, "track")
	snapshot, err := reader.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 3 || credentials.Load() != 1 || snapshot.ResourceVersion != initialVersion || len(snapshot.Pods) != 2 {
		t.Fatalf("snapshot=%+v, requests=%d, credential reads=%d", snapshot, calls.Load(), credentials.Load())
	}
	started := time.Date(2026, 12, 1, 10, 30, 0, 0, time.UTC)
	var exitCode int32
	want := Pod{
		Name: "worker-a", Namespace: "account-a", UID: "uid-a", ResourceVersion: "pod-004",
		OwnerReferences: []OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "worker-75d7498d78", UID: "owner-uuid", Controller: true}},
		NodeName:        "k3s-agent-1", ServiceAccountName: "app-a", Phase: PodRunning, Ready: ReadyTrue,
		ContainerStatuses: []ContainerStatus{{Name: "worker", Image: "registry.example/worker:fixed", ImageID: "registry.example/worker@sha256:config-digest",
			ContainerID: "containerd://running-id", Ready: true, RestartCount: 2, State: ContainerRunning, RunningSince: &started}},
		InitContainerStatuses: []ContainerStatus{{Name: "vault-init", Image: "registry.example/vault:fixed", ImageID: "sha256:vault-config",
			ContainerID: "containerd://init-id", Ready: true, State: ContainerTerminated, Termination: &ContainerTermination{ExitCode: &exitCode}}},
	}
	if !reflect.DeepEqual(snapshot.Pods[0], want) {
		t.Fatalf("Pod = %#v, want %#v", snapshot.Pods[0], want)
	}
	deletion := time.Date(2026, 12, 2, 15, 30, 0, 0, time.UTC)
	want = Pod{Name: "worker-b", Namespace: "account-a", UID: "uid-b", ResourceVersion: "pod-007", Phase: PodPending, DeletionTimestamp: &deletion}
	if !reflect.DeepEqual(snapshot.Pods[1], want) {
		t.Fatalf("pending Pod = %#v, want %#v", snapshot.Pods[1], want)
	}
	projected, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	for _, omitted := range []string{"sample-sensitive-value", "annotation-value", "private-termination-message", "unprojected-debug-container", "not-projected"} {
		if strings.Contains(string(projected), omitted) {
			t.Fatalf("Pod projection leaked %q", omitted)
		}
	}
}

func TestListRejectsInvalidContinuationWithoutReturningPartialSnapshot(t *testing.T) {
	const continuation = "next"
	first := listBody(initialVersion, continuation, fixturePod)
	other := strings.NewReplacer(`"worker-a"`, `"worker-b"`, `"uid-a"`, `"uid-b"`).Replace(fixturePod)
	valid := listBody(initialVersion, "", other)
	for _, tc := range []struct {
		name, response string
		status         int
		want           error
	}{
		{name: "gone with a replacement token", response: `{"kind":"Status","metadata":{"continue":"replacement"},"code":410}`, status: 410, want: ErrExpired},
		{name: "changed collection version", response: listBody("list-010", "", other)},
		{name: "missing collection version", response: strings.Replace(valid, `"resourceVersion":"list-009",`, "", 1)},
		{name: "zero collection version", response: listBody("0", "", other)},
		{name: "missing items", response: `{"kind":"PodList","apiVersion":"v1","metadata":{"resourceVersion":"list-009"}}`},
		{name: "null items", response: `{"kind":"PodList","apiVersion":"v1","metadata":{"resourceVersion":"list-009"},"items":null}`},
		{name: "non-PodList response", response: strings.Replace(valid, `"PodList"`, `"List"`, 1)},
		{name: "wrong apiVersion", response: strings.Replace(valid, `"apiVersion":"v1"`, `"apiVersion":"v2"`, 1)},
		{name: "missing collection metadata and duplicated object", response: strings.Replace(valid, `"metadata":`, `"metadata":{},"metadata":`, 1)},
		{name: "duplicate escaped key", response: strings.Replace(valid, `"items":`, `"it\u0065ms":[],"items":`, 1)},
		{name: "case-alias key", response: strings.Replace(valid, `"items":`, `"Items":[],"items":`, 1)},
		{name: "continued with malformed token", response: listBody(initialVersion, "token\nline", other)},
		{name: "continued with oversize token", response: listBody(initialVersion, strings.Repeat("t", maxContinueBytes+1), other)},
		{name: "repeated token", response: listBody(initialVersion, continuation, other)},
		{name: "null token", response: strings.Replace(valid, `"continue":""`, `"continue":null`, 1)},
		{name: "terminal page claims remaining items", response: strings.Replace(valid, `"continue":""`, `"continue":"","remainingItemCount":1`, 1)},
		{name: "duplicate UID", response: listBody(initialVersion, "", strings.Replace(other, `"uid-b"`, `"uid-a"`, 1))},
		{name: "duplicate Pod name", response: listBody(initialVersion, "", strings.Replace(other, `"worker-b"`, `"worker-a"`, 1))},
		{name: "wrong namespace", response: strings.Replace(valid, `"account-a"`, `"account-b"`, 1)},
		{name: "wrong label value", response: strings.Replace(valid, `"iori.example/component":"worker"`, `"iori.example/component":"other"`, 1)},
		{name: "missing label", response: strings.Replace(valid, `"iori.example/component":"worker",`, "", 1)},
		{name: "duplicate label", response: strings.Replace(valid, `"iori.example/component":"worker"`, `"iori.example/component":"other","iori.example/component":"worker"`, 1)},
		{name: "null required UID", response: strings.Replace(valid, `"uid":"uid-b"`, `"uid":null`, 1)},
		{name: "null Pod", response: listBody(initialVersion, "", "null")},
		{name: "wrong item kind", response: listBody(initialVersion, "", strings.Replace(other, `"metadata":`, `"kind":"Secret","metadata":`, 1))},
		{name: "duplicate Ready condition", response: strings.Replace(valid, `"type":"Initialized"`, `"type":"Ready"`, 1)},
		{name: "ambiguous container state", response: strings.Replace(valid, `"running":`, `"waiting":{},"running":`, 1)},
		{name: "trailing object", response: valid + `{}`},
		{name: "invalid UTF8", response: valid + "\xff"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			reader, _ := testReader(t, func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) == 1 {
					writeJSON(w, first)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				if tc.status != 0 {
					w.WriteHeader(tc.status)
				}
				fmt.Fprint(w, tc.response)
			}, nil)
			want := tc.want
			if want == nil {
				want = ErrInvalidResponse
			}
			got, err := reader.List(t.Context())
			if !errors.Is(err, want) || !errors.Is(err, ErrUnavailable) || got.ResourceVersion != "" || len(got.Pods) != 0 || calls.Load() != 2 {
				t.Fatalf("got snapshot=%+v error=%v requests=%d, want zero snapshot, %v and 2 requests", got, err, calls.Load(), want)
			}
		})
	}
}

func TestListCanStartASecondIndependentFreshRead(t *testing.T) {
	var calls atomic.Int32
	reader, _ := testReader(t, func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if r.URL.Query().Has("continue") || r.URL.Query().Has("resourceVersion") {
			t.Error("new list reused previous query state")
		}
		writeJSON(w, listBody(fmt.Sprintf("list-%d", n), ""))
	}, nil)
	for _, expected := range []ResourceVersion{"list-1", "list-2"} {
		result, err := reader.List(t.Context())
		if err != nil || result.ResourceVersion != expected || result.Pods == nil || len(result.Pods) != 0 {
			t.Fatalf("snapshot=%+v err=%v, want empty snapshot at %s", result, err, expected)
		}
	}
}

func TestListBoundsPaginationBodiesAndDeadline(t *testing.T) {
	t.Run("page budget even when filters return no matches", func(t *testing.T) {
		var pages atomic.Int32
		reader, _ := testReader(t, func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, listBody(initialVersion, fmt.Sprintf("continue-%d", pages.Add(1))))
		}, nil)
		if got, err := reader.List(t.Context()); !errors.Is(err, ErrLimit) || got.ResourceVersion != "" || pages.Load() != maxPages {
			t.Fatalf("snapshot=%+v err=%v pages=%d", got, err, pages.Load())
		}
	})
	t.Run("aggregate Pod count", func(t *testing.T) {
		var pages atomic.Int32
		reader, _ := testReader(t, func(w http.ResponseWriter, _ *http.Request) {
			page := pages.Add(1)
			pods := make([]string, pageSize)
			for i := range pods {
				id := fmt.Sprintf("worker-%d-%d", page, i)
				pods[i] = strings.NewReplacer(`"worker-a"`, `"`+id+`"`, `"uid-a"`, `"`+id+`"`).Replace(fixturePod)
			}
			writeJSON(w, listBody(initialVersion, fmt.Sprintf("continue-%d", page), pods...))
		}, nil)
		if got, err := reader.List(t.Context()); !errors.Is(err, ErrLimit) || got.ResourceVersion != "" || pages.Load() != maxPods/pageSize+1 {
			t.Fatalf("snapshot=%+v err=%v pages=%d", got, err, pages.Load())
		}
	})
	t.Run("oversize streamed response", func(t *testing.T) {
		reader, _ := testReader(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.(http.Flusher).Flush()
			fmt.Fprint(w, strings.Repeat(" ", maxPageBytes+1))
		}, nil)
		if got, err := reader.List(t.Context()); !errors.Is(err, ErrLimit) || got.ResourceVersion != "" {
			t.Fatalf("snapshot=%+v err=%v", got, err)
		}
	})
	t.Run("deadline covers a stalled continuation body", func(t *testing.T) {
		var pages atomic.Int32
		reader, _ := testReader(t, func(w http.ResponseWriter, r *http.Request) {
			if pages.Add(1) == 1 {
				writeJSON(w, listBody(initialVersion, "next", fixturePod))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		}, func(cfg *Config) { cfg.Timeout = 250 * time.Millisecond })
		if got, err := reader.List(t.Context()); !errors.Is(err, context.DeadlineExceeded) || got.ResourceVersion != "" || pages.Load() != 2 {
			t.Fatalf("snapshot=%+v err=%v pages=%d", got, err, pages.Load())
		}
	})
}

func TestListTransportAndInstalledScope(t *testing.T) {
	t.Run("redirect target never receives credentials", func(t *testing.T) {
		var destinationCalls atomic.Int32
		destination := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			destinationCalls.Add(1)
			writeJSON(w, listBody(initialVersion, ""))
		}))
		defer destination.Close()
		reader, _ := testReader(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, destination.URL+r.URL.RequestURI(), http.StatusTemporaryRedirect)
		}, nil)
		if got, err := reader.List(t.Context()); !errors.Is(err, ErrUnavailable) || got.ResourceVersion != "" || destinationCalls.Load() != 0 {
			t.Fatalf("snapshot=%+v err=%v redirect calls=%d", got, err, destinationCalls.Load())
		}
	})
	t.Run("no transport without valid credential", func(t *testing.T) {
		reader, _ := testReader(t, func(http.ResponseWriter, *http.Request) { t.Error("malformed credential reached server") }, func(cfg *Config) {
			cfg.Credentials = func(context.Context) (string, error) { return "test-reader\r\nInjected: invalid", nil }
		})
		if _, err := reader.List(t.Context()); !errors.Is(err, ErrUnavailable) || strings.Contains(err.Error(), "Injected") {
			t.Fatalf("credential error = %v", err)
		}
	})
	t.Run("installed roots and hostname both enforced", func(t *testing.T) {
		var calls atomic.Int32
		_, cfg := testReader(t, func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1)
			writeJSON(w, listBody(initialVersion, ""))
		}, nil)
		wrongName := cfg
		wrongName.Origin = strings.Replace(wrongName.Origin, "127.0.0.1", "localhost", 1)
		tlsWrongName, err := New(wrongName)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tlsWrongName.List(t.Context()); !errors.Is(err, ErrUnavailable) || calls.Load() != 0 {
			t.Fatalf("hostname error=%v, server requests=%d", err, calls.Load())
		}
		cfg.RootCAs = x509.NewCertPool()
		if _, err := New(cfg); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("empty installed roots error=%v", err)
		}
	})
	for _, tc := range []struct {
		name   string
		mutate func(*Config)
	}{
		{"plaintext", func(cfg *Config) { cfg.Origin = strings.Replace(cfg.Origin, "https:", "http:", 1) }},
		{"path", func(cfg *Config) { cfg.Origin += "/records" }},
		{"query", func(cfg *Config) { cfg.Origin += "?query=1" }},
		{"userinfo", func(cfg *Config) { cfg.Origin = strings.Replace(cfg.Origin, "://", "://operator@", 1) }},
		{"invalid namespace", func(cfg *Config) { cfg.Namespace = "account-a/../default" }},
		{"empty match", func(cfg *Config) { cfg.MatchLabels = nil }},
		{"selector injection", func(cfg *Config) { cfg.MatchLabels = map[string]string{selectKey: "one,other=two"} }},
		{"invalid label prefix", func(cfg *Config) { cfg.MatchLabels = map[string]string{"UPPER.example/a": "one"} }},
		{"missing credential provider", func(cfg *Config) { cfg.Credentials = nil }},
		{"missing roots", func(cfg *Config) { cfg.RootCAs = nil }},
		{"missing timeout", func(cfg *Config) { cfg.Timeout = 0 }},
		{"unbounded timeout", func(cfg *Config) { cfg.Timeout = maxTimeout + time.Second }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, cfg := testReader(t, func(http.ResponseWriter, *http.Request) { t.Error("invalid config reached server") }, nil)
			tc.mutate(&cfg)
			if _, err := New(cfg); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("config error=%v", err)
			}
		})
	}
}

func TestReaderNamespaceDNSLabel(t *testing.T) {
	_, cfg := testReader(t, func(http.ResponseWriter, *http.Request) {
		t.Error("creating a reader must not call Kubernetes")
	}, nil)
	for _, tc := range []struct {
		name, namespace string
		valid           bool
	}{
		{name: "single letter", namespace: "a", valid: true},
		{name: "single digit", namespace: "7", valid: true},
		{name: "internal hyphens", namespace: "7--a", valid: true},
		{name: "maximum length", namespace: "7" + strings.Repeat("-", 61) + "z", valid: true},
		{name: "empty"},
		{name: "oversized", namespace: "7" + strings.Repeat("-", 62) + "z"},
		{name: "leading hyphen", namespace: "-a"},
		{name: "trailing hyphen", namespace: "a-"},
		{name: "uppercase", namespace: "aB"},
		{name: "underscore", namespace: "a_b"},
		{name: "subdomain", namespace: "a.b"},
		{name: "non-ASCII", namespace: "aé"},
		{name: "trailing newline", namespace: "a\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := cfg
			cfg.Namespace = tc.namespace
			reader, err := New(cfg)
			if !tc.valid {
				if reader != nil || !errors.Is(err, ErrInvalidConfig) {
					t.Fatalf("New namespace %q = %v, %v; want ErrInvalidConfig", tc.namespace, reader, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("New namespace %q: %v", tc.namespace, err)
			}
			wantPath := "/api/v1/namespaces/" + tc.namespace + "/pods"
			if reader.endpoint.Path != wantPath {
				t.Fatalf("reader path = %q; want %q", reader.endpoint.Path, wantPath)
			}
		})
	}
}

func testReader(t *testing.T, handler http.HandlerFunc, setup func(*Config)) (*Reader, Config) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	cfg := Config{
		Origin: server.URL, RootCAs: roots, Namespace: "account-a", MatchLabels: map[string]string{selectKey: selectValue},
		Credentials: func(context.Context) (string, error) { return "test-reader", nil }, Timeout: 3 * time.Second,
	}
	if setup != nil {
		setup(&cfg)
	}
	reader, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return reader, cfg
}

func listBody(version, token string, pods ...string) string {
	return fmt.Sprintf(`{"kind":"PodList","apiVersion":"v1","metadata":{"resourceVersion":%q,"continue":%q},"items":[%s]}`,
		version, token, strings.Join(pods, ","))
}

func writeJSON(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	fmt.Fprint(w, body)
}

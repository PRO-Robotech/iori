// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

const (
	arbiterImage      = "registry.example/iori/fence@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	arbiterNamespace  = `{"kind":"Namespace","apiVersion":"v1","metadata":{"name":"account-a","uid":"namespace-a","resourceVersion":"17"},"status":{"phase":"Active"}}`
	arbiterJobMissing = `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","details":{"name":"migrate-54","group":"batch","kind":"jobs"},"code":404}`
	arbiterCollection = "/apis/batch/v1/namespaces/account-a/jobs"
	trustedJobPod     = `{"metadata":{"labels":{"component":"migrate"}},"spec":{"restartPolicy":"Never","serviceAccountName":"application","containers":[{"image":"work.example/app:test","name":"migrate","command":["/migrate", "up"]}]}}`
)

func arbiterClaim() JobClaim {
	return JobClaim{Name: "migrate-54", RunMarker: "reserved-command-54", FenceMarker: "fenced-command-54"}
}

func newTestJobArbiter(t *testing.T, handler http.HandlerFunc, setup func(*JobArbiterConfig)) *JobArbiter {
	t.Helper()
	_, config := testReader(t, handler, nil)
	cfg := JobArbiterConfig{Config: config, NamespaceUID: "namespace-a", SentinelImage: arbiterImage}
	if setup != nil {
		setup(&cfg)
	}
	arbiter, err := NewJobArbiter(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return arbiter
}

func TestJobArbiterAuthoritativeEmpty(t *testing.T) {
	for _, tt := range []struct {
		name, response, namespaceAfter string
		code, reads                    int
		want                           error
	}{
		{name: "exact absence", response: arbiterJobMissing, code: 404, reads: 2, want: ErrJobSlotEmpty},
		{name: "generic proxy 404", response: `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}`, code: 404, reads: 1, want: ErrInvalidResponse},
		{name: "wrong scope of 404", response: strings.Replace(arbiterJobMissing, `"batch"`, `"apps"`, 1), code: 404, reads: 1, want: ErrInvalidResponse},
		{name: "wrong name in 404", response: strings.Replace(arbiterJobMissing, `"migrate-54"`, `"migrate-55"`, 1), code: 404, reads: 1, want: ErrInvalidResponse},
		{name: "duplicate status member", response: strings.Replace(arbiterJobMissing, `"code":404`, `"code":401,"code":404`, 1), code: 404, reads: 1, want: ErrInvalidResponse},
		{name: "unauthenticated", response: arbiterJobMissing, code: 401, reads: 1, want: ErrUnavailable},
		{name: "denied", response: arbiterJobMissing, code: 403, reads: 1, want: ErrUnavailable},
		{name: "namespace recreated", response: arbiterJobMissing, namespaceAfter: strings.Replace(arbiterNamespace, `"namespace-a"`, `"namespace-b"`, 1), code: 404, reads: 2, want: ErrJobIdentityMismatch},
		{name: "namespace terminating", response: arbiterJobMissing, namespaceAfter: strings.Replace(arbiterNamespace, `"Active"`, `"Terminating"`, 1), code: 404, reads: 2, want: ErrJobIdentityMismatch},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var namespaceReads, credentialReads atomic.Int32
			arbiter := newTestJobArbiter(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "Bearer test-arbiter" ||
					r.Header.Get("Cache-Control") != "no-cache, no-store" {
					t.Errorf("expected an authenticated Most Recent GET: %s %s", r.Method, r.URL)
				}
				switch r.URL.Path {
				case jobNamespacePath:
					body := arbiterNamespace
					if namespaceReads.Add(1) == 2 && tt.namespaceAfter != "" {
						body = tt.namespaceAfter
					}
					writeJSON(w, body)
				case jobPath:
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(tt.code)
					_, _ = io.WriteString(w, tt.response)
				default:
					t.Errorf("unexpected path %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}, func(cfg *JobArbiterConfig) {
				cfg.Credentials = func(context.Context) (string, error) {
					credentialReads.Add(1)
					return "test-arbiter", nil
				}
			})
			got, err := arbiter.Read(t.Context(), arbiterClaim())
			if got != (JobObject{}) || !errors.Is(err, tt.want) || namespaceReads.Load() != int32(tt.reads) || credentialReads.Load() != 1 {
				t.Fatalf("read = %+v, %v; Namespace GETs = %d, credentials = %d", got, err, namespaceReads.Load(), credentialReads.Load())
			}
		})
	}
}

func TestJobArbiterReadsRunTemplateOnlyForTheBoundNativeJob(t *testing.T) {
	claim := arbiterClaim()
	template := strings.Replace(trustedJobPod, `"component":"migrate"`,
		`"component":"migrate","batch.kubernetes.io/controller-uid":"job-uid","batch.kubernetes.io/job-name":"migrate-54"`, 1)
	stored := `{"kind":"Job","apiVersion":"batch/v1","metadata":{"name":"migrate-54","namespace":"account-a","uid":"job-uid",` +
		`"resourceVersion":"42","annotations":{"` + JobCommandAnnotation + `":"` + claim.RunMarker + `","` +
		JobNamespaceUIDAnnotation + `":"namespace-a","` + JobKindAnnotation + `":"run"},"labels":{"scope":"migration"},` +
		`"finalizers":["` + JobRetentionFinalizer + `"]},"spec":{"parallelism":1,"completions":1,"backoffLimit":0,"suspend":false,` +
		`"completionMode":"NonIndexed","podReplacementPolicy":"Failed","template":` + template + `}}`
	for _, test := range []struct {
		name, job, namespaceAfter string
		uid                       UID
		want                      error
	}{
		{name: "exact Job", job: stored, uid: "job-uid"},
		{name: "wrong bound UID", job: stored, uid: "foreign-uid", want: ErrJobIdentityMismatch},
		{name: "wrong template UID", job: strings.Replace(stored, `controller-uid":"job-uid"`, `controller-uid":"other"`, 1),
			uid: "job-uid", want: ErrJobIdentityMismatch},
		{name: "foreign generated Job name", job: strings.Replace(stored, `job-name":"migrate-54`, `job-name":"some-other-job`, 1),
			uid: "job-uid", want: ErrJobIdentityMismatch},
		{name: "replaced namespace", job: stored, uid: "job-uid", want: ErrJobIdentityMismatch,
			namespaceAfter: strings.Replace(arbiterNamespace, "namespace-a", "namespace-b", 1)},
	} {
		t.Run(test.name, func(t *testing.T) {
			var namespaceReads atomic.Int32
			arbiter := newTestJobArbiter(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case jobNamespacePath:
					body := arbiterNamespace
					if namespaceReads.Add(1) == 2 && test.namespaceAfter != "" {
						body = test.namespaceAfter
					}
					writeJSON(w, body)
				case jobPath:
					writeJSON(w, test.job)
				default:
					t.Errorf("unexpected read of %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}, func(cfg *JobArbiterConfig) { cfg.MatchLabels = map[string]string{"scope": "migration"} })
			got, err := arbiter.ReadRunTemplate(t.Context(), claim, test.uid)
			if !errors.Is(err, test.want) || (err != nil && got != nil) || (err == nil && string(got) != template) || namespaceReads.Load() != 2 {
				t.Fatalf("template read = %s, %v; Namespace GETs = %d", got, err, namespaceReads.Load())
			}
		})
	}
}

func TestJobArbiterChecksThePinnedNamespaceForAdmission(t *testing.T) {
	for _, tc := range []struct {
		name, response string
		want           error
	}{
		{name: "active", response: arbiterNamespace},
		{name: "recreated", response: strings.Replace(arbiterNamespace, "namespace-a", "namespace-b", 1), want: ErrJobIdentityMismatch},
		{name: "terminating", response: strings.Replace(arbiterNamespace, "Active", "Terminating", 1), want: ErrJobIdentityMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reads atomic.Int32
			arbiter := newTestJobArbiter(t, func(w http.ResponseWriter, r *http.Request) {
				reads.Add(1)
				if r.Method != http.MethodGet || r.URL.Path != jobNamespacePath || r.URL.RawQuery != "" {
					t.Errorf("namespace check accessed %s %s", r.Method, r.URL)
				}
				writeJSON(w, tc.response)
			}, nil)
			if err := arbiter.CheckNamespace(t.Context()); !errors.Is(err, tc.want) || reads.Load() != 1 {
				t.Fatalf("namespace read = %v, calls %d", err, reads.Load())
			}
		})
	}
}

func TestJobArbiterPreparesFenceWithoutSendingIt(t *testing.T) {
	var reads, posts atomic.Int32
	arbiter := newTestJobArbiter(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == jobNamespacePath:
			reads.Add(1)
			writeJSON(w, arbiterNamespace)
		case r.Method == http.MethodPost && r.URL.Path == arbiterCollection:
			posts.Add(1)
			w.WriteHeader(http.StatusCreated)
		default:
			t.Errorf("unexpected Kubernetes request: %s %s", r.Method, r.URL)
		}
	}, nil)
	send, err := arbiter.PrepareFence(t.Context(), arbiterClaim())
	if err != nil || send == nil || reads.Load() != 1 || posts.Load() != 0 {
		t.Fatalf("preparation read %d namespace(s), sent %d POST(s), error %v", reads.Load(), posts.Load(), err)
	}
	if err := send(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := send(t.Context()); !errors.Is(err, ErrInvalidJobQuery) || posts.Load() != 1 || reads.Load() != 2 {
		t.Fatalf("prepared request sent %d POST(s), read %d namespace(s), error %v", posts.Load(), reads.Load(), err)
	}
}

func TestJobArbiterSendsAuditIDOnOneFenceCreate(t *testing.T) {
	const auditID = "df9cd543-253b-4b80-aecb-fc72c5156930"
	var posts atomic.Int32
	arbiter := newTestJobArbiter(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == jobNamespacePath:
			if r.Header.Get("Audit-ID") != "" {
				t.Error("fence Audit-ID reached a Namespace read")
			}
			writeJSON(w, arbiterNamespace)
		case r.Method == http.MethodPost && r.URL.Path == arbiterCollection:
			posts.Add(1)
			if values := r.Header.Values("Audit-ID"); len(values) != 1 || values[0] != auditID || r.Header.Get("Idempotency-Key") != "" {
				t.Errorf("unexpected audit correlation headers: %v", values)
			}
			w.WriteHeader(http.StatusConflict)
		default:
			t.Errorf("unexpected Kubernetes request: %s %s", r.Method, r.URL)
		}
	}, nil)
	send, err := arbiter.PrepareFenceDispatch(t.Context(), arbiterClaim())
	if err != nil || send == nil || posts.Load() != 0 {
		t.Fatalf("preparation sent %d POST(s): %v", posts.Load(), err)
	}
	if err := send(t.Context(), ""); !errors.Is(err, ErrInvalidJobQuery) || posts.Load() != 0 {
		t.Fatalf("missing Audit-ID sent %d POST(s): %v", posts.Load(), err)
	}
	if err := send(t.Context(), auditID); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("conflicting CREATE returned %v", err)
	}
	if err := send(t.Context(), auditID); !errors.Is(err, ErrInvalidJobQuery) || posts.Load() != 1 {
		t.Fatalf("prepared fence sent %d POST(s): %v", posts.Load(), err)
	}
}

func TestJobArbiterRejectsInvalidInputsAndCredentials(t *testing.T) {
	handler := func(http.ResponseWriter, *http.Request) { t.Error("invalid data reached Kubernetes") }
	arbiter := newTestJobArbiter(t, handler, nil)
	for _, claim := range []JobClaim{
		{Name: "../migrate-54", RunMarker: "run", FenceMarker: "fence"},
		{Name: strings.Repeat("a", 64), RunMarker: "run", FenceMarker: "fence"},
		{Name: "migrate-54", RunMarker: "same", FenceMarker: "same"},
		{Name: "migrate-54", RunMarker: "run"},
	} {
		if _, err := arbiter.Read(t.Context(), claim); !errors.Is(err, ErrInvalidJobQuery) {
			t.Fatalf("invalid claim: %v", err)
		}
	}
	for _, template := range []string{
		`{"spec":{"restartPolicy":"OnFailure"}}`,
		`{"spec":{"RestartPolicy":"OnFailure","restartPolicy":"Never"}}`,
		`{"spec":{"restartPolicy":"Never","restartPolicy":"OnFailure"}}`,
		`{"spec":{"restartPolicy":null}}`,
	} {
		if err := arbiter.Create(t.Context(), arbiterClaim(), json.RawMessage(template)); !errors.Is(err, ErrInvalidJobQuery) {
			t.Fatalf("invalid PodTemplate: %v", err)
		}
	}
	denied := newTestJobArbiter(t, handler, func(cfg *JobArbiterConfig) {
		cfg.Credentials = func(context.Context) (string, error) { return "token with space", nil }
	})
	if _, err := denied.Read(t.Context(), arbiterClaim()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("invalid credential: %v", err)
	}
	_, config := testReader(t, handler, nil)
	for _, image := range []string{"", "registry.example/iori/fence:latest", "registry.example/iori/fence@sha256:unverified"} {
		if _, err := NewJobArbiter(JobArbiterConfig{Config: config, NamespaceUID: "namespace-a", SentinelImage: image}); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("invalid sentinel image: %v", err)
		}
	}
}

func TestJobArbiterSameNameRace(t *testing.T) {
	for _, winner := range []string{JobKindRun, JobKindFence} {
		t.Run(winner+" wins", func(t *testing.T) {
			firstWaiting := make(chan struct{})
			release := make(chan struct{})
			var releaseOnce sync.Once
			defer releaseOnce.Do(func() { close(release) })
			var mu sync.Mutex
			var job []byte
			posts := 0
			arbiter := newTestJobArbiter(t, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == jobNamespacePath:
					writeJSON(w, arbiterNamespace)
				case r.Method == http.MethodGet && r.URL.Path == jobPath:
					mu.Lock()
					defer mu.Unlock()
					if len(job) == 0 {
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusNotFound)
						_, _ = io.WriteString(w, arbiterJobMissing)
						return
					}
					writeJSON(w, string(job))
				case r.Method == http.MethodPost && r.URL.Path == arbiterCollection:
					if r.URL.RawQuery != "" || r.Header.Get("Authorization") != "Bearer test-reader" ||
						r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Idempotency-Key") != "" {
						t.Errorf("expected a direct authenticated create: %s", r.URL)
					}
					raw, err := io.ReadAll(r.Body)
					if err != nil {
						t.Error(err)
						return
					}
					native, kind := testStoredJob(t, raw)
					if kind != winner {
						close(firstWaiting)
						select {
						case <-release:
						case <-r.Context().Done():
							return
						}
					}
					mu.Lock()
					defer mu.Unlock()
					posts++
					if len(job) != 0 {
						w.WriteHeader(http.StatusConflict)
						return
					}
					job = native
					w.WriteHeader(http.StatusCreated)
					_, _ = io.WriteString(w, `{"kind":"untrusted response body"}`)
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
				}
			}, nil)
			create := func(kind string) error {
				if kind == JobKindRun {
					return arbiter.Create(t.Context(), arbiterClaim(), json.RawMessage(trustedJobPod))
				}
				return arbiter.InstallFence(t.Context(), arbiterClaim())
			}
			if _, err := arbiter.Read(t.Context(), arbiterClaim()); !errors.Is(err, ErrJobSlotEmpty) {
				t.Fatalf("initial read = %v", err)
			}
			loser := JobKindRun
			if winner == JobKindRun {
				loser = JobKindFence
			}
			loserResult := make(chan error, 1)
			go func() { loserResult <- create(loser) }()
			select {
			case <-firstWaiting:
			case err := <-loserResult:
				t.Fatalf("delayed create prematurely returned: %v", err)
			}
			if err := create(winner); err != nil {
				t.Fatalf("winning HTTP request failed: %v", err)
			}
			releaseOnce.Do(func() { close(release) })
			if err := <-loserResult; !errors.Is(err, ErrUnavailable) {
				t.Fatalf("losing HTTP request = %v", err)
			}
			if got, err := arbiter.Read(t.Context(), arbiterClaim()); err != nil || got != (JobObject{UID: "job-uid", Kind: winner}) {
				t.Fatalf("read = %+v, %v", got, err)
			}
			mu.Lock()
			defer mu.Unlock()
			if posts != 2 {
				t.Fatalf("expected exactly two reserved sends, got %d", posts)
			}
		})
	}
}

func testStoredJob(t *testing.T, raw []byte) ([]byte, string) {
	t.Helper()
	var job struct {
		Kind, ApiVersion string
		Metadata         map[string]json.RawMessage
		Spec             map[string]json.RawMessage
	}
	if err := json.Unmarshal(raw, &job); err != nil {
		t.Errorf("invalid Job request: %v", err)
		return nil, ""
	}
	var annotations map[string]string
	if err := json.Unmarshal(job.Metadata["annotations"], &annotations); err != nil {
		t.Errorf("invalid Job annotations: %v", err)
		return nil, ""
	}
	kind := annotations[JobKindAnnotation]
	if job.Kind != "Job" || job.ApiVersion != "batch/v1" || string(job.Metadata["name"]) != `"migrate-54"` ||
		string(job.Metadata["namespace"]) != `"account-a"` || job.Metadata["generateName"] != nil ||
		string(job.Metadata["finalizers"]) != `["`+JobRetentionFinalizer+`"]` || job.Spec["ttlSecondsAfterFinished"] != nil ||
		annotations[JobNamespaceUIDAnnotation] != "namespace-a" {
		t.Errorf("unexpected Job wire shape: %s", raw)
	}
	switch kind {
	case JobKindRun:
		if annotations[JobCommandAnnotation] != arbiterClaim().RunMarker || string(job.Spec["parallelism"]) != "1" ||
			string(job.Spec["suspend"]) != "false" || string(job.Spec["template"]) != strings.ReplaceAll(trustedJobPod, ", ", ",") {
			t.Errorf("unexpected run wire shape: %s", raw)
		}
	case JobKindFence:
		wantTemplate := `{"spec":{"restartPolicy":"Never","automountServiceAccountToken":false,"enableServiceLinks":false,` +
			`"containers":[{"name":"fence","image":"` + arbiterImage + `","command":["/bin/false"]}]}}`
		if annotations[JobCommandAnnotation] != arbiterClaim().FenceMarker || string(job.Spec["parallelism"]) != "0" ||
			string(job.Spec["suspend"]) != "true" || string(job.Spec["template"]) != wantTemplate {
			t.Errorf("unexpected fence wire shape: %s", raw)
		}
		// Project the defaults that a real API adds to the submitted sentinel.
		job.Spec["template"] = json.RawMessage(`{"metadata":{"creationTimestamp":null,"labels":{"batch.kubernetes.io/job-name":"migrate-54"}},` +
			`"spec":{"containers":[{"name":"fence","image":"` + arbiterImage + `","command":["/bin/false"],` +
			`"resources":{},"terminationMessagePath":"/dev/termination-log","terminationMessagePolicy":"File","imagePullPolicy":"IfNotPresent"}],` +
			`"restartPolicy":"Never","terminationGracePeriodSeconds":30,"dnsPolicy":"ClusterFirst","automountServiceAccountToken":false,` +
			`"enableServiceLinks":false,"securityContext":{},"schedulerName":"default-scheduler"}}`)
	default:
		t.Errorf("unexpected Job kind %q", kind)
	}
	job.Metadata["uid"] = json.RawMessage(`"job-uid"`)
	job.Metadata["resourceVersion"] = json.RawMessage(`"42"`)
	stored, err := json.Marshal(map[string]any{"kind": job.Kind, "apiVersion": job.ApiVersion, "metadata": job.Metadata, "spec": job.Spec})
	if err != nil {
		t.Errorf("encode stored Job: %v", err)
	}
	return stored, kind
}

func TestJobArbiterNeedsIndependentReadAfterLostCreateResponse(t *testing.T) {
	var mu sync.Mutex
	var stored []byte
	posts := 0
	arbiter := newTestJobArbiter(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == jobNamespacePath:
			writeJSON(w, arbiterNamespace)
		case r.Method == http.MethodPost && r.URL.Path == arbiterCollection:
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			posts++
			stored, _ = testStoredJob(t, raw)
			mu.Unlock()
			connection, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_ = connection.Close()
		case r.Method == http.MethodGet && r.URL.Path == jobPath:
			mu.Lock()
			defer mu.Unlock()
			writeJSON(w, string(stored))
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
		}
	}, nil)
	if err := arbiter.Create(t.Context(), arbiterClaim(), json.RawMessage(trustedJobPod)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unacknowledged create = %v", err)
	}
	if got, err := arbiter.Read(t.Context(), arbiterClaim()); err != nil || got != (JobObject{UID: "job-uid", Kind: JobKindRun}) {
		t.Fatalf("read after lost response = %+v, %v", got, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if posts != 1 {
		t.Fatalf("create replayed despite lost response: %d total sends", posts)
	}
}

func TestJobArbiterRejectsForeignOrChangedNativeObjects(t *testing.T) {
	const uid = `"job-uid"`
	claim := arbiterClaim()
	arbiter := &JobArbiter{
		scope:         namespacedReader{namespace: "account-a", namespaceUID: "namespace-a", matchLabels: map[string]string{"scope": "migration"}},
		sentinelImage: arbiterImage,
	}
	sentinel := `{"kind":"Job","apiVersion":"batch/v1","metadata":{"name":"migrate-54","namespace":"account-a","uid":` + uid +
		`,"resourceVersion":"42","annotations":{"` + JobCommandAnnotation + `":"` + claim.FenceMarker + `","` +
		JobNamespaceUIDAnnotation + `":"namespace-a","` + JobKindAnnotation + `":"fence"},"labels":{"scope":"migration"},` +
		`"finalizers":["` + JobRetentionFinalizer + `"]},"spec":{"parallelism":0,"completions":1,"backoffLimit":0,"suspend":true,` +
		`"completionMode":"NonIndexed","podReplacementPolicy":"Failed","template":` + string(arbiter.fenceTemplate()) + `},` +
		`"status":{"ready":0,"terminating":0,"uncountedTerminatedPods":{},"conditions":[{"type":"Suspended","status":"True"}]}}`
	for _, tt := range []struct {
		name, old, replacement string
		want                   error
	}{
		{name: "exact suspended object"},
		{name: "foreign marker", old: claim.FenceMarker, replacement: "other-command", want: ErrJobIdentityMismatch},
		{name: "old marker with run class", old: claim.FenceMarker, replacement: claim.RunMarker, want: ErrJobIdentityMismatch},
		{name: "foreign Namespace UID", old: `"namespace-a"`, replacement: `"namespace-b"`, want: ErrJobIdentityMismatch},
		{name: "missing UID", old: `"uid":` + uid + `,`, replacement: "", want: ErrInvalidResponse},
		{name: "missing finalizer", old: JobRetentionFinalizer, replacement: "another.example/keep", want: ErrJobIdentityMismatch},
		{name: "GC owner", old: `"finalizers"`, replacement: `"ownerReferences":[{"name":"other"}],"finalizers"`, want: ErrJobIdentityMismatch},
		{name: "pending deletion", old: `"finalizers"`, replacement: `"deletionTimestamp":"2026-12-05T10:30:00Z","finalizers"`, want: ErrJobIdentityMismatch},
		{name: "TTL enabled", old: `"parallelism":0`, replacement: `"parallelism":0,"ttlSecondsAfterFinished":60`, want: ErrJobIdentityMismatch},
		{name: "unsuspended", old: `"suspend":true`, replacement: `"suspend":false`, want: ErrJobIdentityMismatch},
		{name: "nonzero parallelism", old: `"parallelism":0`, replacement: `"parallelism":1`, want: ErrJobIdentityMismatch},
		{name: "execution observed", old: `"conditions"`, replacement: `"active":1,"conditions"`, want: ErrJobIdentityMismatch},
		{name: "terminating pod", old: `"terminating":0`, replacement: `"terminating":1`, want: ErrJobIdentityMismatch},
		{name: "uncounted pod", old: `"uncountedTerminatedPods":{}`, replacement: `"uncountedTerminatedPods":{"failed":["pod-1"]}`, want: ErrJobIdentityMismatch},
		{name: "foreign digest", old: "0123456789abcdef", replacement: "0123456789ab0123", want: ErrJobIdentityMismatch},
		{name: "token automount", old: `"automountServiceAccountToken":false`, replacement: `"automountServiceAccountToken":true`, want: ErrJobIdentityMismatch},
		{name: "init container", old: `"containers"`, replacement: `"initContainers":[{"name":"run"}],"containers"`, want: ErrJobIdentityMismatch},
		{name: "mutated command", old: "/bin/false", replacement: "/trigger-job", want: ErrJobIdentityMismatch},
		{name: "inherited credentials", old: `"containers"`, replacement: `"imagePullSecrets":[{"name":"credentials"}],"containers"`, want: ErrJobIdentityMismatch},
	} {
		t.Run(tt.name, func(t *testing.T) {
			raw := sentinel
			if tt.old != "" {
				if !strings.Contains(raw, tt.old) {
					t.Fatal("requested fixture mutation not found")
				}
				raw = strings.Replace(raw, tt.old, tt.replacement, 1)
			}
			got, err := arbiter.decodeJob([]byte(raw), claim, nil)
			want := JobObject{UID: "job-uid", Kind: JobKindFence}
			if tt.want != nil {
				want = JobObject{}
			}
			if got != want || !errors.Is(err, tt.want) {
				t.Fatalf("decoded = %+v, %v; want %+v, %v", got, err, want, tt.want)
			}
		})
	}
}

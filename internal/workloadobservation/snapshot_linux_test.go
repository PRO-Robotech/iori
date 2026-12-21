// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestSnapshotWindowRejectsAnUnobservedPoint(t *testing.T) {
	sampler := new(SnapshotSampler)
	now := time.Now().UTC().Truncate(time.Millisecond)
	window := SnapshotWindow{owner: sampler, notBefore: now.Add(-2 * time.Second), expiresAt: now.Add(time.Second)}
	for _, at := range []time.Time{
		window.NotBefore().Add(-time.Millisecond),
		now.Add(time.Minute),
		now.Add(time.Microsecond),
	} {
		if _, err := sampler.Finish(t.Context(), window, at); !errors.Is(err, ErrLaunchUnavailable) {
			t.Fatalf("invalid point %s: %v", at, err)
		}
	}
}

func TestSameWorkloadRequiresTheSameRuntimeAndPodVersions(t *testing.T) {
	makeRead := func() snapshotRead {
		return snapshotRead{clusterID: "cluster", namespaceUID: "namespace", profileID: "profile", resourceVersion: "101",
			ordinary: ordinarySnapshotRead{podListOpening: "100", identity: ordinaryDeploymentIdentity{
				command:       effectreadback.InstalledDeploymentHead{Sequence: 12, Marker: "command"},
				deploymentUID: "deployment", deploymentResourceVersion: "70",
				replicaSetUID: "replica-set", replicaSetResourceVersion: "90", serviceAccountUID: "service-account",
			}},
			selection: effectreadback.WorkloadSelection{InstanceIDs: []string{"one", "two"}},
			population: []snapshotPod{
				{uid: "one", resourceVersion: "93", ready: kubeobserve.ReadyTrue},
				{uid: "two", resourceVersion: "97", ready: kubeobserve.ReadyTrue},
				{uid: "three", resourceVersion: "98", ready: kubeobserve.ReadyFalse},
			},
			instances: []effectreadback.NativeWorkloadInstance{
				{Instance: statusevidence.Instance{InstanceID: "one", ProfileID: "profile"}, PodResourceVersion: "93", RuntimeStateVersion: "task-a"},
				{Instance: statusevidence.Instance{InstanceID: "two", ProfileID: "profile"}, PodResourceVersion: "97", RuntimeStateVersion: "task-b"},
			}}
	}
	first, last := makeRead(), makeRead()
	if !first.sameWorkload(last) {
		t.Fatal("the same observed objects should match")
	}
	for _, change := range []func(*snapshotRead){
		func(read *snapshotRead) { read.instances[0].PodResourceVersion = "104" },
		func(read *snapshotRead) { read.instances[1].RuntimeStateVersion = "different-task" },
		func(read *snapshotRead) { read.instances[1].ProfileID = "other-profile" },
		func(read *snapshotRead) { read.profileID = "other-profile" },
		func(read *snapshotRead) { read.selection.InstanceIDs = []string{"two"} },
		func(read *snapshotRead) { read.population[2].resourceVersion = "104" },
		func(read *snapshotRead) { read.population[2].uid = "replacement" },
		func(read *snapshotRead) { read.population[2].ready = kubeobserve.ReadyTrue },
		func(read *snapshotRead) { read.ordinary.identity.command.Sequence++ },
		func(read *snapshotRead) { read.ordinary.identity.deploymentResourceVersion = "105" },
		func(read *snapshotRead) { read.ordinary.identity.replicaSetUID = "replacement" },
		func(read *snapshotRead) { read.ordinary.identity.serviceAccountUID = "replacement" },
	} {
		last := makeRead()
		change(&last)
		if first.sameWorkload(last) {
			t.Fatal("changed source could cover an earlier observation point")
		}
	}
}

func TestSnapshotReadyPodsUsesReadySubsetOfExactLivePopulation(t *testing.T) {
	first := kubeobserve.Pod{UID: "pod-a", ResourceVersion: "12", Phase: kubeobserve.PodRunning, Ready: kubeobserve.ReadyTrue}
	second := kubeobserve.Pod{UID: "pod-b", ResourceVersion: "15", Phase: kubeobserve.PodRunning, Ready: kubeobserve.ReadyFalse}
	third := kubeobserve.Pod{UID: "pod-c", ResourceVersion: "19", Phase: kubeobserve.PodPending, Ready: kubeobserve.ReadyFalse}
	retired := kubeobserve.Pod{UID: "retired", ResourceVersion: "13", Phase: kubeobserve.PodSucceeded, Ready: kubeobserve.ReadyTrue}

	population, ready, err := snapshotReadyPods([]kubeobserve.Pod{third, retired, first, second}, 3)
	wantPopulation := []snapshotPod{
		{uid: first.UID, resourceVersion: first.ResourceVersion, ready: first.Ready},
		{uid: second.UID, resourceVersion: second.ResourceVersion, ready: second.Ready},
		{uid: third.UID, resourceVersion: third.ResourceVersion, ready: third.Ready},
	}
	if err != nil || len(ready) != 1 || ready[0].UID != first.UID || !slices.Equal(population, wantPopulation) {
		t.Fatalf("wrong Ready subset or live population: ready=%v population=%v err=%v", ready, population, err)
	}

	for _, tc := range []struct {
		name string
		pods []kubeobserve.Pod
	}{
		{name: "missing Pod", pods: []kubeobserve.Pod{first, second, retired}},
		{name: "extra live Pod", pods: []kubeobserve.Pod{first, second, third, {UID: "pod-d", Phase: kubeobserve.PodRunning, Ready: kubeobserve.ReadyTrue}}},
		{name: "no Ready attempt", pods: []kubeobserve.Pod{{UID: first.UID, Phase: first.Phase, Ready: kubeobserve.ReadyFalse}, second, third}},
		{name: "unknown readiness", pods: []kubeobserve.Pod{first, second, {UID: third.UID, Phase: third.Phase, Ready: kubeobserve.ReadyUnknown}}},
		{name: "unreported readiness", pods: []kubeobserve.Pod{first, second, {UID: third.UID, Phase: third.Phase}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if population, ready, err := snapshotReadyPods(tc.pods, 3); !errors.Is(err, ErrLaunchUnavailable) || population != nil || ready != nil {
				t.Fatalf("invalid population should be unavailable: ready=%v population=%v err=%v", ready, population, err)
			}
		})
	}
}

func TestSnapshotContinuityWithDifferentCollectionVersions(t *testing.T) {
	const checkpoint = `{"type":"BOOKMARK","object":{"kind":"PartialObjectMetadata","apiVersion":"meta.k8s.io/v1","metadata":{"resourceVersion":"114"}}}`
	const laterUnrelated = `{"type":"MODIFIED","object":{"kind":"PartialObjectMetadata","apiVersion":"meta.k8s.io/v1",` +
		`"metadata":{"resourceVersion":"115","namespace":"account-a","name":"unrelated","uid":"outside","labels":{"slot":"other"}}}}`
	const selectedEvent = `{"type":"ADDED","object":{"kind":"PartialObjectMetadata","apiVersion":"meta.k8s.io/v1",` +
		`"metadata":{"resourceVersion":"111","namespace":"account-a","name":"transient","uid":"transient","labels":{"slot":"worker"}}}}`
	for _, tc := range []struct {
		name      string
		mode      bool
		first     kubeobserve.ResourceVersion
		last      kubeobserve.ResourceVersion
		events    string
		want      bool
		wantCalls int32
	}{
		{name: "default mode accepts equal numeric versions", last: "101", want: true},
		{name: "default mode accepts equal opaque versions", first: "list-a", last: "list-a", want: true},
		{name: "default mode rejects different versions", last: "114"},
		{name: "monotone equal versions", mode: true, last: "101", want: true},
		{name: "monotone equal opaque versions", mode: true, first: "list-a", last: "list-a"},
		{name: "monotone equal zero versions", mode: true, first: "0", last: "0"},
		{name: "monotone proven gap", mode: true, last: "114", events: laterUnrelated, want: true, wantCalls: 2},
		{name: "monotone transient selected Pod", mode: true, last: "114", events: selectedEvent + "\n" + laterUnrelated, wantCalls: 2},
		{name: "monotone checkpoint before end", mode: true, last: "115", events: checkpoint, wantCalls: 2},
		{name: "monotone empty end", mode: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				call := calls.Add(1)
				query := r.URL.Query()
				if r.URL.Path != "/api/v1/namespaces/account-a/pods" || query.Get("resourceVersion") != "101" {
					t.Errorf("unexpected continuity scope: %s", r.URL)
				}
				w.Header().Set("Content-Type", "application/json")
				if call == 1 {
					if query.Get("labelSelector") != "slot=worker" || query.Get("resourceVersionMatch") != "Exact" || query.Has("watch") {
						t.Errorf("unexpected baseline LIST: %s", r.URL)
					}
					fmt.Fprintln(w, `{"kind":"PodList","apiVersion":"v1","metadata":{"resourceVersion":"101"},"items":[`+
						`{"metadata":{"name":"worker-a","namespace":"account-a","uid":"one","resourceVersion":"93","labels":{"slot":"worker"}},`+
						`"spec":{},"status":{"phase":"Running"}}]}`)
					return
				}
				if call != 2 || query.Get("watch") != "true" || query.Has("labelSelector") {
					t.Errorf("unexpected namespaced metadata WATCH: %s", r.URL)
				}
				fmt.Fprintln(w, tc.events)
			}))
			defer server.Close()
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			reader, err := kubeobserve.New(kubeobserve.Config{Origin: server.URL, RootCAs: roots, Namespace: "account-a",
				MatchLabels: map[string]string{"slot": "worker"}, Credentials: func(context.Context) (string, error) { return "fixture-token", nil },
				Timeout: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			start := tc.first
			if start == "" {
				start = "101"
			}
			sampler := &SnapshotSampler{Kubernetes: reader, ProvePodCollectionContinuity: tc.mode}
			ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
			defer cancel()
			if got := sampler.collectionUnchanged(ctx, start, tc.last); got != tc.want || calls.Load() != tc.wantCalls {
				t.Fatalf("confirmed=%v with %d Kubernetes requests, want %v with %d", got, calls.Load(), tc.want, tc.wantCalls)
			}
		})
	}
}

type snapshotAuthorityFunc func(context.Context, workloadfence.Key, string, string) error

func (f snapshotAuthorityFunc) ObserveActiveLaunch(ctx context.Context, key workloadfence.Key, componentID, profileHint string,
	_ func(context.Context, *ioriv1.ControllerTarget, *effectreadback.WorkloadPlan) error,
) error {
	return f(ctx, key, componentID, profileHint)
}

type noSnapshotAudit struct{}

func (noSnapshotAudit) ReadPodCreateAudit(context.Context, kubeobserve.UID) ([]byte, error) {
	return nil, ErrLaunchUnavailable
}

type unusedOrdinaryCommandReader struct{ InstalledDeploymentReader }
type unusedOrdinaryDeploymentSource struct{ OrdinaryDeploymentSource }

func TestOrdinarySnapshotRequiresAConfirmedLaunch(t *testing.T) {
	ctx := WithOrdinaryProofDiagnostic(t.Context())
	sampler := &SnapshotSampler{
		Renderer: &deploymentrender.Renderer{},
		OrdinaryDeployment: &OrdinaryDeploymentObservation{
			Kubernetes: unusedOrdinaryDeploymentSource{},
			Command:    unusedOrdinaryCommandReader{},
		},
		Authority: snapshotAuthorityFunc(func(context.Context, workloadfence.Key, string, string) error { return nil }),
	}
	window, err := sampler.Begin(ctx)
	if !errors.Is(err, ErrLaunchUnavailable) || !window.NotBefore().IsZero() || !window.ExpiresAt().IsZero() {
		t.Fatalf("missing approved launch opened an ordinary window: %v, %v", window.NotBefore(), err)
	}
	if step, _, _ := OrdinaryProofDiagnostic(ctx); step != "active_launch" {
		t.Fatalf("ordinary proof step = %q", step)
	}
}

func TestClosingSnapshotCancelsHistoryWhenFreshLaunchFails(t *testing.T) {
	watchStarted := make(chan struct{})
	watchStopped := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/namespaces/account-a/pods" {
			t.Errorf("unexpected Pod collection path %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("watch") == "true" {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			close(watchStarted)
			<-r.Context().Done()
			close(watchStopped)
			return
		}
		revision := "114"
		if r.URL.Query().Get("resourceVersionMatch") == "Exact" {
			revision = "101"
		}
		fmt.Fprintf(w, `{"kind":"PodList","apiVersion":"v1","metadata":{"resourceVersion":"%s"},"items":[]}`, revision)
	}))
	defer server.Close()

	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	reader, err := kubeobserve.New(kubeobserve.Config{Origin: server.URL, RootCAs: roots, Namespace: "account-a",
		MatchLabels: map[string]string{"slot": "worker"}, Credentials: func(context.Context) (string, error) {
			return "fixture-token", nil
		}, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	overlapped := false
	sampler := &SnapshotSampler{
		Kubernetes: reader, ProvePodCollectionContinuity: true, ComponentID: "worker",
		Renderer: &deploymentrender.Renderer{}, Pods: &kubeobserve.PodProvenanceReader{}, Audit: noSnapshotAudit{},
		Authority: snapshotAuthorityFunc(func(ctx context.Context, _ workloadfence.Key, componentID, profileHint string) error {
			if componentID != "worker" || profileHint != "opening-profile" {
				t.Errorf("unexpected launch selector: component=%s profile=%s", componentID, profileHint)
			}
			select {
			case <-watchStarted:
				overlapped = true
			case <-ctx.Done():
			}
			return ErrLaunchUnavailable
		}),
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	window := SnapshotWindow{owner: sampler, kubernetes: reader, watchContinuity: true,
		first:     snapshotRead{resourceVersion: "101", profileID: "opening-profile"},
		notBefore: now.Add(-time.Millisecond), expiresAt: now.Add(SnapshotWindowLifetime)}
	if _, err := sampler.Finish(t.Context(), window, now); !errors.Is(err, ErrLaunchUnavailable) || !overlapped {
		t.Fatalf("closing observation did not fail while history overlapped fresh launch lookup: %v (overlap=%v)", err, overlapped)
	}
	select {
	case <-watchStopped:
	case <-time.After(time.Second):
		t.Fatal("history WATCH was left open when the fresh launch lookup failed")
	}
}

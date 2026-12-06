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

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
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
		return snapshotRead{clusterID: "cluster", namespaceUID: "namespace", resourceVersion: "101",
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
		func(read *snapshotRead) { read.selection.InstanceIDs = []string{"two"} },
		func(read *snapshotRead) { read.population[2].resourceVersion = "104" },
		func(read *snapshotRead) { read.population[2].uid = "replacement" },
		func(read *snapshotRead) { read.population[2].ready = kubeobserve.ReadyTrue },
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
	first := snapshotRead{clusterID: "cluster", namespaceUID: "namespace", resourceVersion: "101",
		selection: effectreadback.WorkloadSelection{InstanceIDs: []string{"one"}},
		instances: []effectreadback.NativeWorkloadInstance{{Instance: statusevidence.Instance{InstanceID: "one"}, PodResourceVersion: "93"}}}
	for _, tc := range []struct {
		name      string
		mode      bool
		first     kubeobserve.ResourceVersion
		last      kubeobserve.ResourceVersion
		change    bool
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
		{name: "monotone snapshot changed", mode: true, last: "114", change: true, events: checkpoint},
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
			start := first
			if tc.first != "" {
				start.resourceVersion = tc.first
			}
			last := start
			last.resourceVersion = tc.last
			if tc.change {
				last.selection.InstanceIDs = []string{"other"}
			}
			sampler := &SnapshotSampler{Kubernetes: reader, ProvePodCollectionContinuity: tc.mode}
			ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
			defer cancel()
			if got := sampler.confirmsContinuity(ctx, start, last); got != tc.want || calls.Load() != tc.wantCalls {
				t.Fatalf("confirmed=%v with %d Kubernetes requests, want %v with %d", got, calls.Load(), tc.want, tc.wantCalls)
			}
		})
	}
}

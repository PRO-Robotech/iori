// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
)

const (
	nodeIdentityName = "node-a.example.test"
	nodeIdentityPath = "/api/v1/nodes/" + nodeIdentityName
	nodeIdentityBody = `{"kind":"Node","apiVersion":"v1","metadata":{"name":"` + nodeIdentityName + `","uid":"node-uid","resourceVersion":"42"}}`
)

func TestInstallationWorkloadFenceReadsExactNodeUID(t *testing.T) {
	for _, tc := range []struct {
		name, from, to string
		status         int
		wantErr        error
	}{
		{name: "current cluster-scoped Node"},
		{name: "Node unavailable", status: http.StatusForbidden, wantErr: ErrUnavailable},
		{name: "Node missing", status: http.StatusNotFound, wantErr: ErrUnavailable},
		{name: "empty UID", from: `"uid":"node-uid"`, to: `"uid":""`, wantErr: ErrInvalidResponse},
		{name: "wrong name", from: nodeIdentityName, to: "node-b.example.test", wantErr: ErrPodProvenanceMismatch},
		{name: "wrong kind", from: `"kind":"Node"`, to: `"kind":"Pod"`, wantErr: ErrInvalidResponse},
		{name: "wrong version", from: `"apiVersion":"v1"`, to: `"apiVersion":"apps/v1"`, wantErr: ErrInvalidResponse},
		{name: "invalid resourceVersion", from: `"resourceVersion":"42"`, to: `"resourceVersion":"0"`, wantErr: ErrInvalidResponse},
		{name: "unexpected namespace", from: `"uid":`, to: `"namespace":"namespace-a","uid":`, wantErr: ErrPodProvenanceMismatch},
		{name: "deleting", from: `"uid":`, to: `"deletionTimestamp":"2026-12-21T00:00:00Z","uid":`, wantErr: ErrPodProvenanceMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := nodeIdentityBody
			if tc.from != "" {
				body = strings.Replace(body, tc.from, tc.to, 1)
			}
			identity, requests, credentials := profileIdentityFixture(t, []provenanceResponse{{
				path: nodeIdentityPath, body: body, status: tc.status,
			}})
			reader := &InstallationWorkloadFenceReader{identity: identity}
			want := UID("node-uid")
			if tc.wantErr != nil {
				want = ""
			}
			if got, err := reader.ReadNodeUID(t.Context(), nodeIdentityName); got != want || !errors.Is(err, tc.wantErr) {
				t.Fatalf("UID = %q, error = %v, want %q and %v", got, err, want, tc.wantErr)
			}
			if requests.Load() != 1 || credentials.Load() != 1 {
				t.Fatalf("requests = %d, credential reads = %d", requests.Load(), credentials.Load())
			}
		})
	}
}

func TestInstallationWorkloadFenceNodeRejectsInvalidAddressBeforeReading(t *testing.T) {
	reader, requests, credentials := installationFenceFixture(t, nil)
	for _, name := range []string{"", "node-a/../node-b", "node-a?x=1", "UPPERCASE", "node-a."} {
		if uid, err := reader.ReadNodeUID(t.Context(), name); uid != "" || !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("Node %q gave UID %q and error %v", name, uid, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if uid, err := reader.ReadNodeUID(ctx, nodeIdentityName); uid != "" || !errors.Is(err, context.Canceled) {
		t.Errorf("canceled read gave UID %q and error %v", uid, err)
	}
	if requests.Load() != 0 || credentials.Load() != 0 {
		t.Fatalf("requests = %d, credential reads = %d", requests.Load(), credentials.Load())
	}
}

func TestBindObservedDeploymentUsesOnlyObservedNodeUIDs(t *testing.T) {
	identity, requests, _ := profileIdentityFixture(t, nil)
	key, object := installationFenceScope()
	var calls []string
	lookUp := func(_ context.Context, name string) (UID, error) {
		calls = append(calls, name)
		return UID("uid-" + name), nil
	}
	reader, err := identity.BindObservedDeployment(key, object, "sa-a", lookUp)
	if err != nil {
		t.Fatal(err)
	}
	pin := DeploymentProvenancePin{Name: object.Name, UID: UID(object.UID), ServiceAccountName: key.Address.ApplicationID, ServiceAccountUID: "sa-a"}
	labels := map[string]string{installationWorkloadEnvironmentLabel: object.Name}
	if !reader.Matches(object.ClusterID, object.Namespace, UID(object.NamespaceUID), pin, labels) {
		t.Fatal("observation reader lost the exact installed Deployment binding")
	}

	for range 2 {
		calls = nil
		pods := []RoutedDeploymentPod{
			{Pod: Pod{NodeName: nodeIdentityName}}, {Pod: Pod{NodeName: "node-b"}}, {Pod: Pod{NodeName: nodeIdentityName}},
		}
		if err := reader.readOrdinaryNodes(t.Context(), "profile-reader", pods); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(calls, []string{nodeIdentityName, "node-b"}) {
			t.Fatalf("Node lookups = %v", calls)
		}
		for _, pod := range pods {
			if want := UID("uid-" + pod.NodeName); pod.NodeUID != want {
				t.Errorf("Node %q UID = %q, want %q", pod.NodeName, pod.NodeUID, want)
			}
		}
	}
	if requests.Load() != 0 {
		t.Fatalf("unexpected direct Kubernetes Node requests = %d", requests.Load())
	}
}

func TestBindObservedDeploymentFailsClosedOnMissingNodeEvidence(t *testing.T) {
	key, object := installationFenceScope()
	for _, tc := range []struct {
		name, nodeName string
		uid            UID
		lookupErr      error
		wantCalls      int
		wantErr        error
	}{
		{name: "observer unavailable", nodeName: nodeIdentityName, uid: "unconfirmed", lookupErr: ErrUnavailable, wantErr: ErrUnavailable, wantCalls: 1},
		{name: "observer returned empty UID", nodeName: nodeIdentityName, wantErr: ErrInvalidResponse, wantCalls: 1},
		{name: "observer returned malformed UID", nodeName: nodeIdentityName, uid: "invalid UID", wantErr: ErrInvalidResponse, wantCalls: 1},
		{name: "invalid Node address", nodeName: "node-a/../node-b", wantErr: ErrInvalidResponse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			identity, requests, _ := profileIdentityFixture(t, []provenanceResponse{{path: nodeIdentityPath, body: nodeIdentityBody}})
			if reader, err := identity.BindObservedDeployment(key, object, "sa-a", nil); reader != nil || !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("binding without observer gave %v and error %v", reader, err)
			}
			calls := 0
			reader, err := identity.BindObservedDeployment(key, object, "sa-a", func(_ context.Context, name string) (UID, error) {
				calls++
				if name != tc.nodeName {
					t.Errorf("observer got Node address %q, want %q", name, tc.nodeName)
				}
				return tc.uid, tc.lookupErr
			})
			if err != nil {
				t.Fatal(err)
			}
			pods := []RoutedDeploymentPod{{Pod: Pod{NodeName: tc.nodeName}}}
			err = reader.readOrdinaryNodes(t.Context(), "profile-reader", pods)
			if !errors.Is(err, tc.wantErr) || pods[0].NodeUID != "" || calls != tc.wantCalls || requests.Load() != 0 {
				t.Fatalf("UID = %q, error = %v, observer calls = %d, Kubernetes requests = %d", pods[0].NodeUID, err, calls, requests.Load())
			}
		})
	}
}

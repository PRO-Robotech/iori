// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

const (
	installationFenceAccount     = "acc0123456789abcdefg"
	installationFenceApplication = "iap-0123456789abcdefg"
	installationFenceEnvironment = "ien-0123456789abcdefg"
	installationFenceMarker      = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	installationFenceLabels      = `{"` + installationWorkloadEnvironmentLabel + `":"` + installationFenceEnvironment + `"}`
	installationFenceDeployment  = `{
	  "kind":"Deployment","apiVersion":"apps/v1",
	  "metadata":{"name":"` + installationFenceEnvironment + `","namespace":"` + installationFenceAccount + `",
	    "uid":"deployment-a","resourceVersion":"31","labels":` + installationFenceLabels + `,
	    "annotations":{
	      "` + WorkloadGateAnnotation + `":"` + testFenceGateOpen + `",
	      "` + WorkloadCommandAnnotation + `":"none",
	      "` + WorkloadSlotIntentAnnotation + `":"` + installationFenceMarker + `",
	      "` + WorkloadSlotNamespaceUIDAnnotation + `":"namespace-a",
	      "` + WorkloadSlotServiceAccountUIDAnnotation + `":"sa-a"}},
	  "spec":{"replicas":0,"selector":{"matchLabels":` + installationFenceLabels + `},
	    "template":{"metadata":{"labels":` + installationFenceLabels + `},
	      "spec":{"serviceAccountName":"` + installationFenceApplication + `"}}}
	}`
)

func TestInstallationWorkloadFenceReadsExactSlot(t *testing.T) {
	reader, requests, credentials := installationFenceFixture(t, installationFenceResponses())
	key, object := installationFenceScope()
	got, err := reader.Read(t.Context(), key, object)
	want := workloadfence.ObjectState{Object: object, ResourceVersion: "31", Gate: testFenceGateOpen, Command: "none", ServiceAccountUID: "sa-a"}
	if err != nil || got != want || requests.Load() != 4 || credentials.Load() != 1 {
		t.Fatalf("state = %+v, error = %v, requests = %d, credential reads = %d", got, err, requests.Load(), credentials.Load())
	}
}

func TestInstallationWorkloadFenceRejectsUnprovenLifetimes(t *testing.T) {
	for _, test := range []struct {
		name  string
		at    int
		from  string
		to    string
		reads int
	}{
		{"terminating Namespace", 0, "Active", "Terminating", 1},
		{"replacement Deployment", 1, "deployment-a", "deployment-b", 2},
		{"invalid creation marker", 1, installationFenceMarker, "bootstrap", 2},
		{"foreign Namespace annotation", 1, "namespace-a", "namespace-b", 2},
		{"empty ServiceAccount annotation", 1, "sa-a", "", 2},
		{"foreign ServiceAccount annotation", 1, "sa-a", "sa-b", 3},
		{"wrong selector", 1, `"matchLabels":` + installationFenceLabels, `"matchLabels":{"app":"other"}`, 2},
		{"wrong Deployment label", 1, `"labels":` + installationFenceLabels, `"labels":{"app":"other"}`, 2},
		{"default ServiceAccount on dormant Deployment", 1, `"serviceAccountName":"` + installationFenceApplication + `"`, `"serviceAccountName":"default"`, 2},
		{"wrong live ServiceAccount", 2, installationFenceApplication, "unrelated", 3},
		{"replacement ServiceAccount", 2, "sa-a", "sa-b", 3},
		{"replacement Namespace during reads", 3, "namespace-a", "namespace-b", 4},
	} {
		t.Run(test.name, func(t *testing.T) {
			responses := installationFenceResponses()
			changed := strings.Replace(responses[test.at].body, test.from, test.to, 1)
			if changed == responses[test.at].body {
				t.Fatal("fixture was unchanged")
			}
			responses[test.at].body = changed
			reader, requests, _ := installationFenceFixture(t, responses)
			key, object := installationFenceScope()
			got, err := reader.Read(t.Context(), key, object)
			if got != (workloadfence.ObjectState{}) || !errors.Is(err, workloadfence.ErrUnavailable) {
				t.Fatalf("accepted unproven slot: %+v, %v", got, err)
			}
			if int(requests.Load()) != test.reads {
				t.Fatalf("requests = %d, want %d", requests.Load(), test.reads)
			}
		})
	}
}

func TestInstallationWorkloadFenceRejectsUnboundScopeBeforeRequest(t *testing.T) {
	reader, requests, credentials := installationFenceFixture(t, nil)
	for _, edit := range []func(*workloadfence.Key, *workloadfence.Object){
		func(_ *workloadfence.Key, o *workloadfence.Object) { o.ClusterID = "foreign-cluster" },
		func(k *workloadfence.Key, o *workloadfence.Object) {
			k.Address.AccountID, o.Namespace = "uncanonical-account", "uncanonical-account"
		},
		func(_ *workloadfence.Key, o *workloadfence.Object) { o.Namespace = "acc1123456789abcdefg" },
		func(k *workloadfence.Key, _ *workloadfence.Object) { k.Address.ApplicationID = "unbound" },
		func(_ *workloadfence.Key, o *workloadfence.Object) { o.Name = "ien-1123456789abcdefg" },
		func(_ *workloadfence.Key, o *workloadfence.Object) { o.UID = "" },
	} {
		key, object := installationFenceScope()
		edit(&key, &object)
		if got, err := reader.Read(t.Context(), key, object); got != (workloadfence.ObjectState{}) || !errors.Is(err, workloadfence.ErrInvalid) {
			t.Fatalf("accepted unbound scope: %+v, %v", got, err)
		}
	}
	if requests.Load() != 0 || credentials.Load() != 0 {
		t.Fatalf("requests = %d, credential reads = %d", requests.Load(), credentials.Load())
	}
}

func installationFenceScope() (workloadfence.Key, workloadfence.Object) {
	address := store.Address{AccountID: installationFenceAccount, ProjectID: "project-a",
		ApplicationID: installationFenceApplication, EnvironmentID: installationFenceEnvironment}
	key := workloadfence.Key{InstallationID: "installation-a", OwnerID: "owner-a", TargetID: "target-a", Address: address}
	object := workloadfence.Object{ClusterID: "cluster-a", Namespace: address.AccountID, NamespaceUID: "namespace-a",
		Name: address.EnvironmentID, UID: "deployment-a"}
	return key, object
}

func installationFenceResponses() []provenanceResponse {
	namespacePath := "/api/v1/namespaces/" + installationFenceAccount
	namespace := strings.Replace(profileNamespace, "account-a", installationFenceAccount, 1)
	return []provenanceResponse{
		{path: namespacePath, body: namespace},
		{path: "/apis/apps/v1/namespaces/" + installationFenceAccount + "/deployments/" + installationFenceEnvironment, body: installationFenceDeployment},
		{path: namespacePath + "/serviceaccounts/" + installationFenceApplication,
			body: strings.NewReplacer("account-a", installationFenceAccount, "app-a", installationFenceApplication).Replace(provenanceAccount)},
		{path: namespacePath, body: namespace},
	}
}

func installationFenceFixture(t *testing.T, responses []provenanceResponse) (*InstallationWorkloadFenceReader, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	var requests, credentials atomic.Int32
	_, config := testReader(t, func(w http.ResponseWriter, req *http.Request) {
		index := int(requests.Add(1)) - 1
		if index >= len(responses) {
			t.Errorf("unexpected Kubernetes request %s %s", req.Method, req.URL)
			http.NotFound(w, req)
			return
		}
		checkWorkloadFenceRequest(t, req, http.MethodGet, responses[index].path)
		writeJSON(w, responses[index].body)
	}, nil)
	reader, err := NewInstallationWorkloadFenceReader(ProfileIdentityConfig{
		ClusterID: "cluster-a", Origin: config.Origin, RootCAs: config.RootCAs, Timeout: config.Timeout,
		Credentials: func(ctx context.Context) (string, error) {
			credentials.Add(1)
			return config.Credentials(ctx)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(reader.CloseIdleConnections)
	return reader, &requests, &credentials
}

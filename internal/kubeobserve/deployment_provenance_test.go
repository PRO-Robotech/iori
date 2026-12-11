// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	provenanceDeploymentPath = "/apis/apps/v1/namespaces/account-a/deployments/workload-a"
	provenanceReplicaSetPath = "/apis/apps/v1/namespaces/account-a/replicasets/owner-a"
	provenanceDeployment     = `{"kind":"Deployment","apiVersion":"apps/v1","metadata":{
	  "name":"workload-a","namespace":"account-a","uid":"deployment-a","resourceVersion":"30"}}`
	provenanceReplicaSet = `{"kind":"ReplicaSet","apiVersion":"apps/v1","metadata":{
	  "name":"owner-a","namespace":"account-a","uid":"owner-uid","resourceVersion":"32",
	  "ownerReferences":[{"apiVersion":"apps/v1","kind":"Deployment","name":"workload-a","uid":"deployment-a","controller":true}]}}`
)

func deploymentProvenancePin() DeploymentProvenancePin {
	return DeploymentProvenancePin{Name: "workload-a", UID: "deployment-a", ServiceAccountName: "app-a", ServiceAccountUID: "sa-a"}
}

func deploymentProvenanceFixture() []provenanceResponse {
	return []provenanceResponse{
		{path: provenanceNamespacePath, body: provenanceNamespace},
		{path: provenanceAccountPath, body: provenanceAccount},
		{path: provenanceDeploymentPath, body: provenanceDeployment},
		{path: provenanceReplicaSetPath, body: provenanceReplicaSet},
		{path: provenancePodPath, body: provenancePod},
		{path: provenancePodPath, body: provenancePod},
		{path: provenanceReplicaSetPath, body: provenanceReplicaSet},
		{path: provenanceDeploymentPath, body: provenanceDeployment},
		{path: provenanceAccountPath, body: provenanceAccount},
		{path: provenanceNamespacePath, body: provenanceNamespace},
	}
}

func TestPinnedDeploymentProvenanceOverlapsIndependentReads(t *testing.T) {
	var credentialCalls atomic.Int32
	pin := deploymentProvenancePin()
	reader, requests := deploymentProvenanceReaderFixture(t, deploymentProvenanceFixture(), func(cfg *PodProvenanceConfig) {
		cfg.Deployment = &pin
		cfg.Credentials = func(context.Context) (string, error) {
			credentialCalls.Add(1)
			return "test-reader", nil
		}
	})
	pin.UID = "foreign-deployment"
	query := provenanceQuery()
	got, err := reader.Get(t.Context(), query)
	want := DeploymentProvenance{Name: "workload-a", UID: "deployment-a", ResourceVersion: "30", ReplicaSetResourceVersion: "32"}
	if err != nil || got.Deployment != want || got.Pod.UID != query.UID || got.Pod.ResourceVersion != "40" ||
		got.Controller != query.Owner || got.NamespaceUID != "namespace-a" || got.ServiceAccountUID != "sa-a" ||
		requests.Load() != 10 || credentialCalls.Load() != 1 {
		t.Fatalf("observation = %#v, requests = %d, credentials = %d, error = %v", got, requests.Load(), credentialCalls.Load(), err)
	}
}

func TestPinnedDeploymentProvenanceCancelsSiblingReadOnFailure(t *testing.T) {
	namespaceStarted := make(chan struct{})
	namespaceCanceled := make(chan struct{})
	var requests atomic.Int32
	reader := newProvenanceFixtureReader(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch r.URL.Path {
		case provenanceNamespacePath:
			close(namespaceStarted)
			<-r.Context().Done()
			close(namespaceCanceled)
		case provenanceAccountPath:
			select {
			case <-namespaceStarted:
				w.WriteHeader(http.StatusServiceUnavailable)
			case <-r.Context().Done():
			}
		default:
			t.Errorf("identity failure reached %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}, func(cfg *PodProvenanceConfig) {
		pin := deploymentProvenancePin()
		cfg.Deployment = &pin
	})
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	got, err := reader.Get(ctx, provenanceQuery())
	if err != ErrUnavailable || !reflect.DeepEqual(got, PodProvenance{}) || requests.Load() != 2 || ctx.Err() != nil {
		t.Fatalf("observation = %#v, requests = %d, error = %v, context = %v", got, requests.Load(), err, ctx.Err())
	}
	select {
	case <-namespaceCanceled:
	case <-ctx.Done():
		t.Fatal("failed ServiceAccount check left the Namespace request running")
	}
}

func TestGetAdmittedFromAuditJoinsPinnedDeploymentProvenance(t *testing.T) {
	query, admitted, event := admittedPodFixture(t)
	responses := deploymentProvenanceFixture()
	responses[4], responses[5] = admitted[2], admitted[2]
	reader, requests := deploymentProvenanceReaderFixture(t, responses, func(cfg *PodProvenanceConfig) {
		pin := deploymentProvenancePin()
		cfg.Deployment = &pin
	})
	got, err := reader.GetAdmittedFromAudit(t.Context(), query, []byte(event))
	if err != nil || got.Deployment.UID != "deployment-a" || got.Pod.UID != query.UID ||
		got.AuditID != admittedTestAuditID || !podShapeDigest.MatchString(got.TemplateDigest) || requests.Load() != 10 {
		t.Fatalf("admitted Pod = %#v, API requests = %d, error = %v", got, requests.Load(), err)
	}
}

func TestVerifyAdmittedDeploymentRequiresItsExactSelector(t *testing.T) {
	for _, narrowed := range []bool{false, true} {
		query, admitted, event := admittedPodFixture(t)
		responses := deploymentProvenanceFixture()
		responses[4], responses[5] = admitted[2], admitted[2]
		selector := `{"matchLabels":{"iori.example/component":"worker"}}`
		if narrowed {
			selector = `{"matchLabels":{"iori.example/component":"worker","pod-template-hash":"new"}}`
		}
		deployment := strings.TrimSuffix(provenanceDeployment, "}") + `,"spec":{"selector":` + selector + "}}"
		responses[2].body, responses[7].body = deployment, deployment
		reader, _ := deploymentProvenanceReaderFixture(t, responses, func(cfg *PodProvenanceConfig) {
			pin := deploymentProvenancePin()
			cfg.Deployment = &pin
		})
		got, err := reader.VerifyAdmittedLaunch(t.Context(), query, []byte(event), func(json.RawMessage) error { return nil })
		if narrowed {
			if !errors.Is(err, ErrPodProvenanceMismatch) || got.Pod.UID != "" {
				t.Fatalf("accepted a narrowed selector: uid=%q err=%v", got.Pod.UID, err)
			}
		} else if err != nil || got.Pod.UID != query.UID {
			t.Fatalf("exact selector: uid=%q err=%v", got.Pod.UID, err)
		}
	}
}

func TestVerifyAdmittedLaunchRejectsParentVersionChange(t *testing.T) {
	query, admitted, event := admittedPodFixture(t)
	responses := deploymentProvenanceFixture()
	responses[4], responses[5] = admitted[2], admitted[2]
	selector := `,"spec":{"selector":{"matchLabels":{"iori.example/component":"worker"}}}}`
	responses[2].body = strings.TrimSuffix(provenanceDeployment, "}") + selector
	responses[7].body = strings.Replace(responses[2].body, `"30"`, `"31"`, 1)
	reader, requests := deploymentProvenanceReaderFixture(t, responses, func(cfg *PodProvenanceConfig) {
		pin := deploymentProvenancePin()
		cfg.Deployment = &pin
	})
	got, err := reader.VerifyAdmittedLaunch(t.Context(), query, []byte(event), func(json.RawMessage) error { return nil })
	if !errors.Is(err, ErrPodProvenanceMismatch) || !errors.Is(err, errParentResourceVersionChanged) ||
		got.Pod.UID != "" || int(requests.Load()) != len(responses) {
		t.Fatalf("admitted Pod UID = %q, API requests = %d, error = %v", got.Pod.UID, requests.Load(), err)
	}
}

func TestPinnedDeploymentProvenanceRejectsSpoofedControllerChain(t *testing.T) {
	const extraController = `{"apiVersion":"apps/v1","kind":"Deployment","name":"other-workload","uid":"other-deployment","controller":true}`
	for _, test := range []struct {
		name     string
		index    int
		from, to string
		status   int
		want     error
	}{
		{name: "missing Deployment", index: 2, status: http.StatusNotFound, want: ErrUnavailable},
		{name: "recreated Deployment", index: 2, from: `"deployment-a"`, to: `"deployment-b"`, want: ErrPodProvenanceMismatch},
		{name: "Deployment wrong kind", index: 2, from: `"Deployment"`, to: `"ReplicaSet"`, want: ErrInvalidResponse},
		{name: "Deployment wrong group version", index: 2, from: `"apps/v1"`, to: `"apps/v1beta1"`, want: ErrInvalidResponse},
		{name: "Deployment wrong namespace", index: 2, from: `"account-a"`, to: `"account-b"`, want: ErrPodProvenanceMismatch},
		{name: "Deployment wrong name", index: 2, from: `"workload-a"`, to: `"workload-b"`, want: ErrPodProvenanceMismatch},
		{name: "Deployment deleting", index: 2, from: `"resourceVersion":"30"`, to: `"resourceVersion":"30","deletionTimestamp":"2026-12-05T10:30:00Z"`, want: ErrPodProvenanceMismatch},
		{name: "missing ReplicaSet", index: 3, status: http.StatusNotFound, want: ErrUnavailable},
		{name: "ReplicaSet UID fails Pod controller binding", index: 3, from: `"owner-uid"`, to: `"owner-recreated"`, want: ErrPodProvenanceMismatch},
		{name: "ReplicaSet wrong kind", index: 3, from: `"ReplicaSet"`, to: `"StatefulSet"`, want: ErrInvalidResponse},
		{name: "ReplicaSet wrong group version", index: 3, from: `"apps/v1"`, to: `"apps/v1beta1"`, want: ErrInvalidResponse},
		{name: "ReplicaSet wrong namespace", index: 3, from: `"account-a"`, to: `"account-b"`, want: ErrPodProvenanceMismatch},
		{name: "ReplicaSet wrong name", index: 3, from: `"owner-a"`, to: `"owner-b"`, want: ErrPodProvenanceMismatch},
		{name: "ReplicaSet deleting", index: 3, from: `"resourceVersion":"32"`, to: `"resourceVersion":"32","deletionTimestamp":"2026-12-05T10:30:00Z"`, want: ErrPodProvenanceMismatch},
		{name: "ReplicaSet points to a different Deployment UID", index: 3, from: `"deployment-a"`, to: `"deployment-b"`, want: ErrPodProvenanceMismatch},
		{name: "ReplicaSet points to a different Deployment name", index: 3, from: `"workload-a"`, to: `"workload-b"`, want: ErrPodProvenanceMismatch},
		{name: "ReplicaSet points to owner kind other than Deployment", index: 3, from: `"Deployment"`, to: `"StatefulSet"`, want: ErrPodProvenanceMismatch},
		{name: "ReplicaSet points to wrong Deployment group", index: 3, from: `[{"apiVersion":"apps/v1"`, to: `[{"apiVersion":"apps/v1beta1"`, want: ErrPodProvenanceMismatch},
		{name: "ReplicaSet has noncontroller Deployment reference", index: 3, from: `"controller":true`, to: `"controller":false`, want: ErrPodProvenanceMismatch},
		{name: "ReplicaSet has malformed controller UID", index: 3, from: `"deployment-a"`, to: `""`, want: ErrInvalidResponse},
		{name: "ReplicaSet has multiple controllers", index: 3, from: `}]`, to: `},` + extraController + `]`, want: ErrInvalidResponse},
		{name: "Pod has a spoofed ReplicaSet UID", index: 4, from: `"owner-uid"`, to: `"owner-recreated"`, want: ErrPodProvenanceMismatch},
		{name: "Pod has a spoofed ReplicaSet name", index: 4, from: `"owner-a"`, to: `"owner-b"`, want: ErrPodProvenanceMismatch},
		{name: "Pod has multiple controllers", index: 4, from: `}]`, to: `},` + extraController + `]`, want: ErrInvalidResponse},
		{name: "Pod uses a different ServiceAccount", index: 4, from: `"app-a"`, to: `"app-b"`, want: ErrPodProvenanceMismatch},
	} {
		t.Run(test.name, func(t *testing.T) {
			responses := deploymentProvenanceFixture()
			if test.from != "" {
				responses[test.index].body = strings.Replace(responses[test.index].body, test.from, test.to, 1)
			}
			responses[test.index].status = test.status
			requireDeploymentProvenanceRejection(t, responses, test.index, test.want)
		})
	}
}

func TestPinnedDeploymentProvenanceRejectsInterveningChanges(t *testing.T) {
	for _, test := range []struct {
		name             string
		index            int
		from, to         string
		parentChangeOnly bool
	}{
		{name: "Pod version", index: 5, from: `"40"`, to: `"41"`},
		{name: "Pod owner", index: 5, from: `"owner-uid"`, to: `"owner-other"`},
		{name: "ReplicaSet version", index: 6, from: `"32"`, to: `"33"`, parentChangeOnly: true},
		{name: "ReplicaSet controller", index: 6, from: `"deployment-a"`, to: `"deployment-b"`},
		{name: "Deployment version", index: 7, from: `"30"`, to: `"31"`, parentChangeOnly: true},
		{name: "Deployment UID", index: 7, from: `"deployment-a"`, to: `"deployment-b"`},
		{name: "ServiceAccount UID", index: 8, from: `"sa-a"`, to: `"sa-b"`},
		{name: "Namespace UID", index: 9, from: `"namespace-a"`, to: `"namespace-b"`},
	} {
		t.Run(test.name, func(t *testing.T) {
			responses := deploymentProvenanceFixture()
			responses[test.index].body = strings.Replace(responses[test.index].body, test.from, test.to, 1)
			lastRead := test.index
			if test.parentChangeOnly {
				lastRead = len(responses) - 1
			}
			err := requireDeploymentProvenanceRejection(t, responses, lastRead, ErrPodProvenanceMismatch)
			if errors.Is(err, errParentResourceVersionChanged) != test.parentChangeOnly {
				t.Fatalf("unexpected parent-only version conflict classification: %v", err)
			}
		})
	}
}

func TestPinnedDeploymentProvenanceChecksRemainingIdentitiesAfterParentVersionChange(t *testing.T) {
	for _, test := range []struct {
		name     string
		index    int
		from, to string
		status   int
		want     error
	}{
		{name: "Deployment UID", index: 7, from: `"deployment-a"`, to: `"deployment-b"`, want: ErrPodProvenanceMismatch},
		{name: "ServiceAccount UID", index: 8, from: `"sa-a"`, to: `"sa-b"`, want: ErrPodProvenanceMismatch},
		{name: "Namespace API failure", index: 9, status: http.StatusServiceUnavailable, want: ErrUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			responses := deploymentProvenanceFixture()
			responses[6].body = strings.Replace(responses[6].body, `"32"`, `"33"`, 1)
			if test.from != "" {
				responses[test.index].body = strings.Replace(responses[test.index].body, test.from, test.to, 1)
			}
			responses[test.index].status = test.status
			err := requireDeploymentProvenanceRejection(t, responses, test.index, test.want)
			if errors.Is(err, errParentResourceVersionChanged) {
				t.Fatalf("hard provenance rejection classified as a parent-only version conflict: %v", err)
			}
		})
	}
}

func requireDeploymentProvenanceRejection(t *testing.T, responses []provenanceResponse, index int, want error) error {
	t.Helper()
	reader, requests := deploymentProvenanceReaderFixture(t, responses, func(cfg *PodProvenanceConfig) {
		pin := deploymentProvenancePin()
		cfg.Deployment = &pin
	})
	got, err := reader.Get(t.Context(), provenanceQuery())
	for _, end := range deploymentReadPhaseEnds {
		if index < end {
			if !errors.Is(err, want) || !reflect.DeepEqual(got, PodProvenance{}) || int(requests.Load()) != end {
				t.Fatalf("observation = %#v, requests = %d (want %d), error = %v", got, requests.Load(), end, err)
			}
			return err
		}
	}
	t.Fatalf("unexpected deployment rejection index %d", index)
	return err
}

func TestPinnedDeploymentProvenanceRequiresPinnedServiceAccountAndReplicaSet(t *testing.T) {
	reader, requests := provenanceReaderFixture(t, nil, func(cfg *PodProvenanceConfig) {
		pin := deploymentProvenancePin()
		cfg.Deployment = &pin
	})
	for _, change := range []func(*PodProvenanceQuery){
		func(q *PodProvenanceQuery) { q.ServiceAccountName = "other-app" },
		func(q *PodProvenanceQuery) { q.ServiceAccountUID = "other-account" },
		func(q *PodProvenanceQuery) { q.Owner.APIVersion, q.Owner.Kind = "batch/v1", "Job" },
	} {
		query := provenanceQuery()
		change(&query)
		got, err := reader.Get(t.Context(), query)
		if !errors.Is(err, ErrInvalidPodProvenanceQuery) || !reflect.DeepEqual(got, PodProvenance{}) || requests.Load() != 0 {
			t.Fatalf("observation = %#v, requests = %d, error = %v", got, requests.Load(), err)
		}
	}
}

func TestPinnedDeploymentProvenanceConfigRejectsIncompletePin(t *testing.T) {
	_, cfg := testReader(t, nil, nil)
	for _, change := range []func(*DeploymentProvenancePin){
		func(pin *DeploymentProvenancePin) { pin.Name = "../deployment" },
		func(pin *DeploymentProvenancePin) { pin.UID = "" },
		func(pin *DeploymentProvenancePin) { pin.ServiceAccountName = "" },
		func(pin *DeploymentProvenancePin) { pin.ServiceAccountUID = "" },
	} {
		pin := deploymentProvenancePin()
		change(&pin)
		reader, err := NewPodProvenanceReader(PodProvenanceConfig{Config: cfg, NamespaceUID: "namespace-a", Deployment: &pin})
		if !errors.Is(err, ErrInvalidConfig) || reader != nil {
			t.Fatalf("reader = %#v, error = %v", reader, err)
		}
	}
}

var deploymentReadPhaseEnds = [...]int{2, 4, 5, 6, 8, 10}

func deploymentProvenanceReaderFixture(t *testing.T, responses []provenanceResponse, setup func(*PodProvenanceConfig)) (*PodProvenanceReader, *atomic.Int32) {
	t.Helper()
	if len(responses) != deploymentReadPhaseEnds[len(deploymentReadPhaseEnds)-1] {
		t.Fatal("deployment provenance fixture requires a complete set of responses")
	}
	type phase struct {
		remaining     map[string]provenanceResponse
		allStarted    chan struct{}
		responsesLeft int
	}
	var phases []phase
	start := 0
	for _, end := range deploymentReadPhaseEnds {
		expected := phase{remaining: make(map[string]provenanceResponse), allStarted: make(chan struct{}), responsesLeft: end - start}
		for _, response := range responses[start:end] {
			expected.remaining[response.path] = response
		}
		phases = append(phases, expected)
		start = end
	}
	var (
		requests atomic.Int32
		mu       sync.Mutex
		current  int
	)
	reader := newProvenanceFixtureReader(t, func(w http.ResponseWriter, r *http.Request) {
		index := requests.Add(1)
		mu.Lock()
		var response provenanceResponse
		var matched *phase
		if current < len(phases) {
			expected := &phases[current]
			response = expected.remaining[r.URL.Path]
			if matchesProvenanceRequest(r, response.path) {
				delete(expected.remaining, response.path)
				matched = expected
				if len(expected.remaining) == 0 {
					close(expected.allStarted)
				}
			}
		}
		mu.Unlock()
		if matched == nil {
			t.Errorf("unexpected Kubernetes request %d: %s %s", index, r.Method, r.URL.RequestURI())
			http.NotFound(w, r)
			return
		}
		// Each independent pair must overlap. The two Pod reads stay separate
		// phases, and every reading pair must finish before the next phase.
		select {
		case <-matched.allStarted:
			response.write(w)
		case <-r.Context().Done():
		}
		mu.Lock()
		matched.responsesLeft--
		if matched.responsesLeft == 0 {
			current++
		}
		mu.Unlock()
	}, setup)
	return reader, &requests
}

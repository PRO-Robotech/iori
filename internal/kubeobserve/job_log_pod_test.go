// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/podshape"
)

const (
	jobLogPodUID     = "233c968a-5c29-4174-8039-f3a5487dccae"
	jobLogPodName    = "iori-job-e7e3434cd5836230079d2fe18cff871d63cd27fca491722feabcde"
	jobLogPodCreated = "2026-12-20T10:00:00Z"
	jobLogPodCreate  = `{"apiVersion":"v1","kind":"Pod","metadata":{` + jobTrackingMetadata + `
		"name":"` + jobLogPodName + `","namespace":"account-a","uid":"` + jobLogPodUID + `","generateName":"` + jobProvenanceName + `-",
		"labels":{"` + selectKey + `":"` + selectValue + `","` + jobNameLabel + `":"` + jobProvenanceName + `",
			"` + legacyJobNameLabel + `":"` + jobProvenanceName + `","` + jobControllerUIDLabel + `":"` + jobProvenanceUID + `",
			"` + legacyJobControllerUIDLabel + `":"` + jobProvenanceUID + `"},
		"ownerReferences":[{"apiVersion":"batch/v1","kind":"Job","name":"` + jobProvenanceName + `","uid":"` + jobProvenanceUID + `",
			"controller":true,"blockOwnerDeletion":true}]},
		"spec":{"serviceAccountName":"app-a","restartPolicy":"Never","containers":[{"name":"app","image":"fixture:approved"}]}}`
)

func TestReadJobLogPodConfirmsPersistedAttempts(t *testing.T) {
	const apiHost = "kube.job.test"
	roots, _, _ := managedHTTPSLeaf(t, apiHost)
	reader, err := New(Config{
		Origin: "https://" + apiHost, RootCAs: roots, Namespace: "account-a",
		MatchLabels: map[string]string{selectKey: selectValue}, Timeout: time.Second,
		Credentials: func(context.Context) (string, error) { return "job-log-fixture-token", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	want := time.Date(2026, time.December, 20, 10, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name    string
		phase   PodPhase
		counted bool
	}{
		{name: "pending", phase: PodPending},
		{name: "running", phase: PodRunning},
		{name: "failed with tracker", phase: PodFailed},
		{name: "counted failed", phase: PodFailed, counted: true},
		{name: "succeeded with tracker", phase: PodSucceeded},
		{name: "counted succeeded", phase: PodSucceeded, counted: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			query := jobLogPodQuery(t, jobLogPodCreate)
			item := persistedJobLogPod(jobLogPodCreate, test.phase)
			if test.counted {
				item = strings.Replace(item, jobTrackingMetadata, "", 1)
				query.ResourceVersion = ""
			}
			reader.http.Transport = managedHTTPSTestRoundTripper(func(r *http.Request) (*http.Response, error) {
				q := r.URL.Query()
				if r.Method != "GET" || r.URL.Scheme != "https" || r.URL.Host != apiHost ||
					r.URL.Path != "/api/v1/namespaces/account-a/pods" || q.Get("limit") != "2" ||
					q.Get("fieldSelector") != "metadata.name="+jobLogPodName || q.Get("labelSelector") != selectKey+"="+selectValue {
					t.Error("read did not use the namespaced, name-filtered Pod LIST")
				}
				return managedTrafficResponse([]byte(listBody(initialVersion, "", item))), nil
			})
			if got, err := reader.ReadJobLogPod(t.Context(), query); err != nil || !got.Equal(want) {
				t.Fatalf("persisted Job Pod creation time = %v, %v, want %v", got, err, want)
			}
		})
	}
}

func TestJobLogPodRejectsSubstitutedEvidence(t *testing.T) {
	reader := &Reader{namespace: "account-a", matchLabels: map[string]string{selectKey: selectValue}}
	for _, test := range []struct {
		name, from, to string
		sealChanged    bool
		want           error
	}{
		{name: "Pod UID", from: jobLogPodUID, to: jobProvenanceOtherUID, want: ErrPodProvenanceMismatch},
		{name: "Pod name", from: jobLogPodName, to: "other-pod", want: ErrPodProvenanceMismatch},
		{name: "namespace", from: `"account-a"`, to: `"account-b"`, want: ErrPodProvenanceMismatch},
		{name: "ServiceAccount", from: `"app-a"`, to: `"app-b"`, want: ErrPodProvenanceMismatch},
		{name: "environment label", from: `"` + selectKey + `":"` + selectValue + `"`, to: `"` + selectKey + `":"other"`, want: ErrPodProvenanceMismatch},
		{name: "Job UID", from: `"uid":"` + jobProvenanceUID + `"`, to: `"uid":"` + jobProvenanceOtherUID + `"`, want: ErrPodProvenanceMismatch},
		{name: "Job API version", from: `"batch/v1"`, to: `"batch/v1beta1"`, want: ErrPodProvenanceMismatch},
		{name: "Job without control", from: `"controller":true`, to: `"controller":false`, want: ErrPodProvenanceMismatch},
		{name: "second owner", from: `"blockOwnerDeletion":true}]`, to: `"blockOwnerDeletion":true},{"apiVersion":"v1","kind":"ConfigMap","name":"other","uid":"other-uid"}]`, sealChanged: true, want: ErrPodProvenanceMismatch},
		{name: "conflicting modern Job name label", from: `"` + jobNameLabel + `":"` + jobProvenanceName + `"`, to: `"` + jobNameLabel + `":"other"`, sealChanged: true, want: ErrPodProvenanceMismatch},
		{name: "missing modern controller label", from: `,"` + jobControllerUIDLabel + `":"` + jobProvenanceUID + `"`, to: "", sealChanged: true, want: ErrPodProvenanceMismatch},
		{name: "conflicting legacy controller label", from: `"` + legacyJobControllerUIDLabel + `":"` + jobProvenanceUID + `"`, to: `"` + legacyJobControllerUIDLabel + `":"` + jobProvenanceOtherUID + `"`, sealChanged: true, want: ErrPodProvenanceMismatch},
		{name: "resource version", from: `"resourceVersion":"40"`, to: `"resourceVersion":"41"`, want: ErrPodProvenanceMismatch},
		{name: "deleting Pod", from: `"creationTimestamp":`, to: `"deletionTimestamp":"` + jobLogPodCreated + `","creationTimestamp":`, want: ErrPodProvenanceMismatch},
		{name: "invalid creation time", from: jobLogPodCreated, to: "other", want: ErrInvalidResponse},
		{name: "unknown phase", from: `"Running"`, to: `"Unknown"`, want: ErrPodProvenanceMismatch},
		{name: "changed container image", from: `"fixture:approved"`, to: `"fixture:replaced"`, want: ErrPodShapeMismatch},
		{name: "active Pod without tracker", from: jobTrackingMetadata, want: ErrPodShapeMismatch},
	} {
		t.Run(test.name, func(t *testing.T) {
			query := jobLogPodQuery(t, jobLogPodCreate)
			item := persistedJobLogPod(jobLogPodCreate, PodRunning)
			mutateJobFixture(t, &item, test.from, test.to)
			if test.sealChanged {
				changedCreate := jobLogPodCreate
				mutateJobFixture(t, &changedCreate, test.from, test.to)
				query.FinalCreateDigest = jobLogPodQuery(t, changedCreate).FinalCreateDigest
			}
			got, err := decodeLogPod([]byte(listBody(initialVersion, "", item)), reader, query)
			if !errors.Is(err, test.want) || !got.IsZero() {
				t.Fatalf("substituted Job Pod creation time = %v, %v, want %v", got, err, test.want)
			}
		})
	}
}

func jobLogPodQuery(t *testing.T, create string) PodProvenanceQuery {
	t.Helper()
	digest, err := podshape.FinalCreate([]byte(create))
	if err != nil {
		t.Fatal(err)
	}
	return PodProvenanceQuery{
		Name: jobLogPodName, UID: jobLogPodUID, ResourceVersion: "40",
		ServiceAccountName: "app-a", ServiceAccountUID: "67e8700e-25d2-4904-8db8-08009ff20684",
		Owner:             OwnerReference{APIVersion: "batch/v1", Kind: "Job", Name: jobProvenanceName, UID: jobProvenanceUID, Controller: true},
		FinalCreateDigest: digest,
	}
}

func persistedJobLogPod(create string, phase PodPhase) string {
	return strings.NewReplacer(`"apiVersion":"v1","kind":"Pod",`, "",
		`"metadata":{`, `"metadata":{"creationTimestamp":"`+jobLogPodCreated+`","resourceVersion":"40",`,
		`"spec":{`, `"status":{"phase":"`+string(phase)+`"},"spec":{"nodeName":"node-a",`).Replace(create)
}

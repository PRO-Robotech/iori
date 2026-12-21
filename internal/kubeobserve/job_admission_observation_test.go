// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestJobAdmissionObservationRoundTrip(t *testing.T) {
	before := observedJobAdmissionFixture(t)
	observation, err := before.Observation()
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(observation)
	if err != nil {
		t.Fatal(err)
	}
	wantBody := fmt.Sprintf(`{"installationId":"iori-mvp","clusterId":"iori-kind","namespace":"acc0123456789abcdefg",`+
		`"namespaceUid":"10000000-0000-4000-8000-000000000001","profileDigest":%q,"creatorName":%q,`+
		`"creatorUid":"10000000-0000-4000-8000-000000000002",`+
		`"validating":{"uid":"10000000-0000-4000-8000-000000000003","resourceVersion":"17","digest":%q},`+
		`"mutating":{"uid":"10000000-0000-4000-8000-000000000004","resourceVersion":"21","digest":%q}}`,
		before.ProfileDigest, NativeJobPodCreator, before.revision.validating.digest, before.revision.mutating.digest)
	if string(body) != wantBody {
		t.Fatalf("unexpected wire observation: %s", body)
	}
	var received JobAdmissionObservation
	if err := json.Unmarshal(body, &received); err != nil {
		t.Fatal(err)
	}
	expected := before.JobAdmissionActivation
	expected.ProfileDigest = received.ProfileDigest
	after, err := received.Snapshot(expected)
	if err != nil || after != before || !after.Matches(expected.Namespace, UID(expected.NamespaceUID)) ||
		after.Matches(expected.Namespace, UID(expected.CreatorUID)) || after.Matches("acc1123456789abcdefg", UID(expected.NamespaceUID)) {
		t.Fatalf("restored snapshot = %+v, error = %v, want %+v", after, err, before)
	}

	changedValidating, changedMutating := received, received
	changedValidating.Validating.ResourceVersion = "18"
	changedMutating.Mutating.ResourceVersion = "22"
	for _, changed := range []JobAdmissionObservation{changedValidating, changedMutating} {
		later, err := changed.Snapshot(expected)
		if err != nil || later == after || later.JobAdmissionActivation != after.JobAdmissionActivation {
			t.Fatalf("new resourceVersion did not change full snapshot: %+v, error = %v", later, err)
		}
	}
}

func TestJobAdmissionObservationRejectsUnexpectedCoordinates(t *testing.T) {
	before := observedJobAdmissionFixture(t)
	observation, err := before.Observation()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		edit func(*JobAdmissionActivation)
	}{
		{"installation", func(a *JobAdmissionActivation) { a.InstallationID = "other-installation" }},
		{"cluster", func(a *JobAdmissionActivation) { a.ClusterID = "other-cluster" }},
		{"namespace", func(a *JobAdmissionActivation) { a.Namespace = "acc1123456789abcdefg" }},
		{"namespace UID", func(a *JobAdmissionActivation) { a.NamespaceUID = "10000000-0000-4000-8000-000000000005" }},
		{"creator", func(a *JobAdmissionActivation) { a.CreatorName = "system:serviceaccount:kube-system:other" }},
		{"creator UID", func(a *JobAdmissionActivation) { a.CreatorUID = "10000000-0000-4000-8000-000000000006" }},
		{"profile", func(a *JobAdmissionActivation) { a.ProfileDigest = "sha256:" + strings.Repeat("a", 64) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			expected := before.JobAdmissionActivation
			test.edit(&expected)
			if got, err := observation.Snapshot(expected); !errors.Is(err, ErrProfileIdentityMismatch) || got != (JobAdmissionSnapshot{}) {
				t.Fatalf("restored mismatched snapshot = %+v, error = %v", got, err)
			}
		})
	}
}

func TestJobAdmissionObservationRejectsInvalidEvidence(t *testing.T) {
	before := observedJobAdmissionFixture(t)
	for _, test := range []struct {
		name string
		edit func(*JobAdmissionSnapshot)
	}{
		{"missing installation", func(s *JobAdmissionSnapshot) { s.InstallationID = "" }},
		{"invalid cluster", func(s *JobAdmissionSnapshot) { s.ClusterID = "invalid/cluster" }},
		{"invalid namespace", func(s *JobAdmissionSnapshot) { s.Namespace = "other" }},
		{"invalid namespace UID", func(s *JobAdmissionSnapshot) { s.NamespaceUID = "not-a-uuid" }},
		{"invalid creator name", func(s *JobAdmissionSnapshot) { s.CreatorName = "wrong-creator" }},
		{"invalid creator UID", func(s *JobAdmissionSnapshot) { s.CreatorUID = "not-a-uuid" }},
		{"creator equals namespace", func(s *JobAdmissionSnapshot) { s.CreatorUID = s.NamespaceUID }},
		{"invalid validating UID", func(s *JobAdmissionSnapshot) { s.revision.validating.uid = "not-a-uuid" }},
		{"invalid mutating UID", func(s *JobAdmissionSnapshot) { s.revision.mutating.uid = "not-a-uuid" }},
		{"duplicate webhook UID", func(s *JobAdmissionSnapshot) { s.revision.mutating.uid = s.revision.validating.uid }},
		{"webhook UID equals namespace", func(s *JobAdmissionSnapshot) { s.revision.validating.uid = UID(s.NamespaceUID) }},
		{"webhook UID equals creator", func(s *JobAdmissionSnapshot) { s.revision.mutating.uid = UID(s.CreatorUID) }},
		{"invalid validating resourceVersion", func(s *JobAdmissionSnapshot) { s.revision.validating.version = "0" }},
		{"invalid mutating resourceVersion", func(s *JobAdmissionSnapshot) { s.revision.mutating.version = " 21" }},
		{"missing validating digest", func(s *JobAdmissionSnapshot) { s.revision.validating.digest = "" }},
		{"noncanonical mutating digest", func(s *JobAdmissionSnapshot) { s.revision.mutating.digest = "sha256:" + strings.Repeat("A", 64) }},
		{"mismatched digest", func(s *JobAdmissionSnapshot) { s.revision.validating.digest = "sha256:" + strings.Repeat("a", 64) }},
		{"missing profile digest", func(s *JobAdmissionSnapshot) { s.ProfileDigest = "" }},
		{"unexpected profile digest", func(s *JobAdmissionSnapshot) { s.ProfileDigest = "sha256:" + strings.Repeat("a", 64) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			invalid := before
			test.edit(&invalid)
			if got, err := invalid.Observation(); !errors.Is(err, ErrProfileIdentityMismatch) || got != (JobAdmissionObservation{}) {
				t.Fatalf("serialized invalid snapshot = %+v, error = %v", got, err)
			}
		})
	}
}

func TestJobAdmissionObservationCanonicalCA(t *testing.T) {
	ca := jobAdmissionObservationTestCA(t)
	withoutLF := bytes.TrimSuffix(ca, []byte("\n"))
	baseline, err := confirmJobAdmissionFixture(t, ca, ca)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name             string
		pinned, observed []byte
	}{
		{"pinned without LF", withoutLF, ca},
		{"observed without LF", ca, withoutLF},
		{"both without LF", withoutLF, withoutLF},
	} {
		t.Run(test.name, func(t *testing.T) {
			confirmed, err := confirmJobAdmissionFixture(t, test.pinned, test.observed)
			if err != nil || confirmed != baseline {
				t.Fatalf("normalized snapshot = %+v, error = %v, want %+v", confirmed, err, baseline)
			}
			observation, err := confirmed.Observation()
			if err != nil {
				t.Fatal(err)
			}
			body, err := json.Marshal(observation)
			if err != nil {
				t.Fatal(err)
			}
			var received JobAdmissionObservation
			if err := json.Unmarshal(body, &received); err != nil {
				t.Fatal(err)
			}
			expected := baseline.JobAdmissionActivation
			expected.ProfileDigest = received.ProfileDigest
			if restored, err := received.Snapshot(expected); err != nil || restored != baseline {
				t.Fatalf("restored snapshot = %+v, error = %v, want %+v", restored, err, baseline)
			}
		})
	}
}

func TestJobAdmissionObservationRejectsDifferentCABundle(t *testing.T) {
	ca := jobAdmissionObservationTestCA(t)
	withoutLF := bytes.TrimSuffix(ca, []byte("\n"))
	for _, test := range []struct {
		name     string
		observed []byte
	}{
		{"excess LF", append(bytes.Clone(ca), '\n')},
		{"CRLF", append(bytes.Clone(withoutLF), '\r', '\n')},
		{"trailing space", append(bytes.Clone(withoutLF), ' ', '\n')},
		{"leading space", append([]byte{' '}, ca...)},
		{"different certificate", jobAdmissionObservationTestCA(t)},
		{"malformed certificate", []byte("-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----")},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got, err := confirmJobAdmissionFixture(t, ca, test.observed); !errors.Is(err, ErrProfileIdentityMismatch) || got != (JobAdmissionSnapshot{}) {
				t.Fatalf("confirmed mismatched CA = %+v, error = %v", got, err)
			}
		})
	}
}

func observedJobAdmissionFixture(t *testing.T) JobAdmissionSnapshot {
	t.Helper()
	ca := jobAdmissionObservationTestCA(t)
	snapshot, err := confirmJobAdmissionFixture(t, ca, ca)
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func jobAdmissionObservationTestCA(t *testing.T) []byte {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func confirmJobAdmissionFixture(t *testing.T, pinnedCA, observedCA []byte) (JobAdmissionSnapshot, error) {
	t.Helper()
	const (
		namespace    = "acc0123456789abcdefg"
		namespaceUID = UID("10000000-0000-4000-8000-000000000001")
		creatorUID   = UID("10000000-0000-4000-8000-000000000002")
	)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pinnedCA) {
		t.Fatal("invalid test Kubernetes CA")
	}
	coverage, err := NewNativeJobAdmissionCoverage(NativeJobAdmissionCoverageConfig{
		Kubernetes: ProfileIdentityConfig{ClusterID: "iori-kind", Origin: "https://kubernetes.test", RootCAs: roots, Timeout: time.Second,
			Credentials: func(context.Context) (string, error) { return "job-observation-fixture", nil }},
		InstallationID: "iori-mvp", ServiceNamespace: "prt-iori", ServiceName: NativeJobWebhookConfiguration,
		CABundle: pinnedCA, CreatorUID: creatorUID,
	})
	if err != nil {
		return JobAdmissionSnapshot{}, err
	}
	job, pod := coverage.expectedHooks()
	mutation := coverage.expectedMutation()
	job.Client.CABundle, pod.Client.CABundle, mutation.Client.CABundle = observedCA, observedCA, observedCA
	const hooksPath = "/apis/admissionregistration.k8s.io/v1/"
	responses := map[string]any{
		"/api/v1/namespaces/" + namespace: map[string]any{
			"apiVersion": "v1", "kind": "Namespace",
			"metadata": map[string]any{"name": namespace, "uid": namespaceUID, "resourceVersion": "12"},
			"status":   map[string]string{"phase": "Active"},
		},
		"/api/v1/namespaces/kube-system/serviceaccounts/job-controller": map[string]any{
			"apiVersion": "v1", "kind": "ServiceAccount",
			"metadata": map[string]any{"name": "job-controller", "namespace": "kube-system", "uid": creatorUID, "resourceVersion": "15"},
		},
		hooksPath + "validatingwebhookconfigurations/" + NativeJobWebhookConfiguration: map[string]any{
			"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingWebhookConfiguration",
			"metadata": map[string]string{"name": NativeJobWebhookConfiguration, "uid": "10000000-0000-4000-8000-000000000003", "resourceVersion": "17"},
			"webhooks": []nativeJobWebhook{job, pod},
		},
		hooksPath + "mutatingwebhookconfigurations/" + NativeJobWebhookConfiguration: map[string]any{
			"apiVersion": "admissionregistration.k8s.io/v1", "kind": "MutatingWebhookConfiguration",
			"metadata": map[string]string{"name": NativeJobWebhookConfiguration, "uid": "10000000-0000-4000-8000-000000000004", "resourceVersion": "21"},
			"webhooks": []nativeJobWebhook{mutation},
		},
	}
	coverage.reader.http.Transport = materialTestTransport(func(r *http.Request) (*http.Response, error) {
		document, found := responses[r.URL.Path]
		if !found {
			t.Errorf("unexpected Kubernetes path %q", r.URL.Path)
			return nil, ErrUnavailable
		}
		body, err := json.Marshal(document)
		if err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body)),
			Header: http.Header{"Content-Type": {"application/json"}}}, nil
	})
	return coverage.Confirm(t.Context(), namespace, namespaceUID)
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/podshape"
)

func TestVerifyInstalledDeploymentPod(t *testing.T) {
	for _, tc := range []struct {
		name         string
		edit         func(*PodProvenanceQuery, []provenanceResponse)
		wantVerified bool
		wantErr      error
		wantReads    int32
		wantChecks   int
	}{
		{name: "exact installed pod", wantVerified: true, wantReads: 10, wantChecks: 1},
		{name: "foreign deployment selector", wantReads: 4, edit: func(_ *PodProvenanceQuery, responses []provenanceResponse) {
			foreign := strings.Replace(installationFenceLabels, installationFenceEnvironment, "other-environment", 1)
			responses[2].body = strings.Replace(responses[2].body, installationFenceLabels, foreign, 1)
		}},
		{name: "service account replaced after pod reads", wantReads: 10, wantChecks: 1,
			edit: func(_ *PodProvenanceQuery, responses []provenanceResponse) {
				responses[8].body = strings.Replace(responses[8].body, "sa-a", "sa-b", 1)
			}},
		{name: "deployment version changed", wantErr: errParentResourceVersionChanged, wantReads: 10, wantChecks: 1,
			edit: func(_ *PodProvenanceQuery, responses []provenanceResponse) {
				responses[7].body = strings.Replace(responses[7].body, `"30"`, `"31"`, 1)
			}},
		{name: "foreign service account query", wantErr: ErrInvalidPodProvenanceQuery,
			edit: func(q *PodProvenanceQuery, _ []provenanceResponse) { q.ServiceAccountName = "other-account" }},
		{name: "missing CREATE seal", wantErr: ErrInvalidPodProvenanceQuery,
			edit: func(q *PodProvenanceQuery, _ []provenanceResponse) { q.FinalCreateDigest = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, object := installationFenceScope()
			admitted, persisted, _ := admittedPodFixture(t)
			query := admitted.PodProvenanceQuery
			query.ServiceAccountName = key.Address.ApplicationID
			responses := deploymentProvenanceFixture()
			responses[4], responses[5] = persisted[2], persisted[2]
			responses[2].body = strings.TrimSuffix(responses[2].body, "}") +
				`,"spec":{"selector":{"matchLabels":` + installationFenceLabels + "}}}"
			responses[7].body = responses[2].body
			replace := strings.NewReplacer("account-a", key.Address.AccountID, "app-a", key.Address.ApplicationID,
				"workload-a", key.Address.EnvironmentID, `{"iori.example/component":"worker"}`, installationFenceLabels)
			for i := range responses {
				responses[i].path = replace.Replace(responses[i].path)
				responses[i].body = replace.Replace(responses[i].body)
			}
			query.FinalCreateDigest = installedTestPodDigest(t, responses[4].body)
			if tc.edit != nil {
				tc.edit(&query, responses)
			}
			pods, reads := deploymentProvenanceReaderFixture(t, responses, nil)
			identity := ProfileIdentityReader{clusterID: object.ClusterID, origin: pods.origin, http: pods.http,
				credentials: pods.credentials, timeout: pods.timeout}
			checks := 0
			verified, err := identity.VerifyInstalledDeploymentPod(t.Context(), key, object, query, func(raw json.RawMessage) error {
				checks++
				if string(raw) != responses[4].body {
					t.Error("verification received a different Pod body")
				}
				return nil
			})
			if verified != tc.wantVerified || !errors.Is(err, tc.wantErr) || reads.Load() != tc.wantReads || checks != tc.wantChecks {
				t.Fatalf("verified = %v, error = %v, Kubernetes reads = %d, launch checks = %d", verified, err, reads.Load(), checks)
			}
		})
	}
}

func TestVerifyInstalledJobPod(t *testing.T) {
	for _, tc := range []struct {
		name         string
		edit         func(*PodProvenanceQuery, []provenanceResponse)
		rejectLaunch bool
		cancelLaunch bool
		wantVerified bool
		wantErr      error
		wantReads    int32
		wantChecks   int
	}{
		{name: "exact installed pod", wantVerified: true, wantReads: 5, wantChecks: 1},
		{name: "different environment", wantReads: 3, edit: func(_ *PodProvenanceQuery, responses []provenanceResponse) {
			responses[2].body = strings.Replace(responses[2].body, installationFenceEnvironment, "other-environment", 1)
		}},
		{name: "different CREATE shape", wantReads: 3, edit: func(_ *PodProvenanceQuery, responses []provenanceResponse) {
			responses[2].body = strings.Replace(responses[2].body, jobTrackingMetadata, "", 1)
		}},
		{name: "namespace UID changed", wantReads: 1, edit: func(_ *PodProvenanceQuery, responses []provenanceResponse) {
			responses[0].body = strings.Replace(responses[0].body, installedJobTestNamespaceUID, jobProvenanceOtherUID, 1)
		}},
		{name: "service account UID conflicts with identity", wantErr: ErrInvalidPodProvenanceQuery,
			edit: func(q *PodProvenanceQuery, _ []provenanceResponse) { q.ServiceAccountUID = jobProvenanceOtherUID }},
		{name: "Pod read unavailable", wantErr: ErrUnavailable, wantReads: 3, edit: func(_ *PodProvenanceQuery, responses []provenanceResponse) {
			responses[2].status = http.StatusServiceUnavailable
		}},
		{name: "launch mismatch", rejectLaunch: true, wantReads: 3, wantChecks: 1},
		{name: "canceled launch check", rejectLaunch: true, cancelLaunch: true, wantErr: context.Canceled, wantReads: 3, wantChecks: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			live, responses, _ := admittedJobPodFixture(t)
			identity := ProfileIdentityQuery{ClusterID: "cluster-a", AccountID: installationFenceAccount, ApplicationID: installationFenceApplication,
				NamespaceUID: installedJobTestNamespaceUID, ServiceAccountUID: "67e8700e-25d2-4904-8db8-08009ff20684"}
			replace := strings.NewReplacer("account-a", identity.AccountID, "app-a", identity.ApplicationID,
				"namespace-a", string(identity.NamespaceUID), "sa-a", string(identity.ServiceAccountUID),
				`{"iori.example/component":"worker"}`, installationFenceLabels)
			for i := range responses {
				responses[i].path = replace.Replace(responses[i].path)
				responses[i].body = replace.Replace(responses[i].body)
			}
			query := PodProvenanceQuery{
				Name: live.Name, UID: live.UID, ResourceVersion: live.ResourceVersion, ServiceAccountName: identity.ApplicationID,
				ServiceAccountUID: identity.ServiceAccountUID, FinalCreateDigest: installedTestPodDigest(t, responses[2].body),
				Owner: OwnerReference{APIVersion: "batch/v1", Kind: "Job", Controller: true, Name: live.JobName, UID: jobProvenanceUID},
			}
			if tc.edit != nil {
				tc.edit(&query, responses)
			}
			reader, reads, credentials := profileIdentityFixture(t, responses)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			checks := 0
			verified, err := reader.VerifyInstalledJobPod(ctx, identity, installationFenceEnvironment, query, func(raw json.RawMessage) error {
				checks++
				if string(raw) != responses[2].body {
					t.Error("verification received a different Pod body")
				}
				if tc.cancelLaunch {
					cancel()
				}
				if tc.rejectLaunch {
					return errors.New("launch differs from approval")
				}
				return nil
			})
			var wantCredentials int32
			if tc.wantReads != 0 {
				wantCredentials = 1
			}
			if verified != tc.wantVerified || !errors.Is(err, tc.wantErr) || reads.Load() != tc.wantReads ||
				checks != tc.wantChecks || credentials.Load() != wantCredentials {
				t.Fatalf("verified = %v, error = %v, Kubernetes reads = %d, launch checks = %d, credentials = %d",
					verified, err, reads.Load(), checks, credentials.Load())
			}
		})
	}
}

const installedJobTestNamespaceUID = "66e8700e-25d2-4904-8db8-08009ff20684"

func installedTestPodDigest(t *testing.T, body string) string {
	t.Helper()
	digest, err := podshape.Persisted([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

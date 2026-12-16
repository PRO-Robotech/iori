// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

func TestInstallationDeploymentAdmissionReadsCurrentReplicaSet(t *testing.T) {
	const (
		name = installationFenceEnvironment + "-5ff5d"
		uid  = "67eafcb3-6ba4-4aa4-a59d-63fa96dde9fa"
		sa   = "0514129b-34c8-4e3c-b38e-1baf96dadaf4"
		plan = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	)
	labels := strings.TrimSuffix(installationFenceLabels, "}") + `,"pod-template-hash":"5ff5d"}`
	rendered := `{"metadata":{"labels":` + installationFenceLabels +
		`,"annotations":{"iori.pro-robotech.io/launch-plan-digest":"` + plan + `"}},
		"spec":{"serviceAccountName":"` + installationFenceApplication + `",
		  "containers":[{"name":"app","image":"registry.example.com/app:stable"}]}}`
	replicaSet := `{"apiVersion":"apps/v1","kind":"ReplicaSet",
		"metadata":{"name":"` + name + `","namespace":"` + installationFenceAccount +
		`","uid":"` + uid + `","resourceVersion":"40","labels":` + labels + `,
		"ownerReferences":[{"apiVersion":"apps/v1","kind":"Deployment","name":"` + installationFenceEnvironment +
		`","uid":"deployment-a","controller":true}]},
		"spec":{"replicas":1,"selector":{"matchLabels":` + labels + `},"template":` +
		strings.Replace(rendered, installationFenceLabels, labels, 1) + `}}`

	for _, tc := range []struct {
		name      string
		change    func(*WorkloadCreationReceipt, *string, []provenanceResponse)
		wantReads int32
		allowed   bool
	}{
		{name: "current before any Pod exists", change: func(*WorkloadCreationReceipt, *string, []provenanceResponse) {}, wantReads: 5, allowed: true},
		{name: "replaced ReplicaSet", change: func(_ *WorkloadCreationReceipt, _ *string, responses []provenanceResponse) {
			responses[3].body = strings.Replace(responses[3].body, uid, "c0309b8b-dc77-4818-b15a-dfd4b4a16314", 1)
		}, wantReads: 4},
		{name: "foreign Deployment owner", change: func(_ *WorkloadCreationReceipt, _ *string, responses []provenanceResponse) {
			responses[3].body = strings.Replace(responses[3].body, "deployment-a", "deployment-b", 1)
		}, wantReads: 4},
		{name: "old ReplicaSet template", change: func(_ *WorkloadCreationReceipt, _ *string, responses []provenanceResponse) {
			responses[3].body = strings.Replace(responses[3].body, plan, installationFenceMarker, 1)
		}, wantReads: 4},
		{name: "old approved plan", change: func(_ *WorkloadCreationReceipt, expected *string, _ []provenanceResponse) {
			*expected = strings.Replace(*expected, plan, installationFenceMarker, 1)
		}, wantReads: 3},
		{name: "wrong creation receipt", change: func(receipt *WorkloadCreationReceipt, _ *string, _ []provenanceResponse) {
			receipt.Marker = plan
		}, wantReads: 3},
		{name: "namespace replaced during ancestry check", change: func(_ *WorkloadCreationReceipt, _ *string, responses []provenanceResponse) {
			responses[4].body = strings.Replace(responses[4].body, "namespace-a", "namespace-b", 1)
		}, wantReads: 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			responses := installationFenceResponses()
			responses = append(responses[:3], provenanceResponse{
				path: "/apis/apps/v1/namespaces/" + installationFenceAccount + "/replicasets/" + name, body: replicaSet,
			}, responses[3])
			body := strings.ReplaceAll(responses[1].body, "sa-a", sa)
			body, _, _ = strings.Cut(body, `"template":`)
			responses[1].body = strings.Replace(body, `"replicas":0`, `"replicas":1`, 1) + `"template":` + rendered + `}}`
			responses[2].body = strings.Replace(responses[2].body, "sa-a", sa, 1)
			key, object := installationFenceScope()
			receipt := WorkloadCreationReceipt{Object: object, ServiceAccountUID: sa, Marker: installationFenceMarker}
			expected := rendered
			tc.change(&receipt, &expected, responses)
			var requests, credentials int32
			reader := &InstallationWorkloadFenceReader{identity: &ProfileIdentityReader{
				clusterID: object.ClusterID, origin: url.URL{Scheme: "https", Host: "kubernetes.test"}, timeout: 3 * time.Second,
				credentials: func(context.Context) (string, error) {
					credentials++
					return "test-reader", nil
				},
				http: &http.Client{Transport: materialTestTransport(func(req *http.Request) (*http.Response, error) {
					if int(requests) >= len(responses) || req.URL.Host != "kubernetes.test" {
						t.Fatalf("unexpected Kubernetes request %s %s", req.Method, req.URL)
					}
					response := responses[requests]
					requests++
					checkWorkloadFenceRequest(t, req, http.MethodGet, response.path)
					return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
						Body: io.NopCloser(strings.NewReader(response.body))}, nil
				})},
			}}
			got, err := reader.ReadForReplicaSet(t.Context(), key, receipt, name, uid, json.RawMessage(expected))
			if tc.allowed {
				if err != nil || got.Object != object || got.ServiceAccountUID != sa {
					t.Fatalf("current ReplicaSet binding = %+v, %v", got, err)
				}
			} else if err == nil || got != (workloadfence.ObjectState{}) {
				t.Fatalf("unqualified ReplicaSet binding = %+v, %v", got, err)
			}
			if requests != tc.wantReads || credentials != 1 {
				t.Fatalf("read %d native objects and %d credentials", requests, credentials)
			}
		})
	}
}

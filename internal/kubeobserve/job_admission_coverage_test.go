// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNativeJobAdmissionCoverageRequiresBothFailClosedHooks(t *testing.T) {
	for _, mode := range []string{
		"installed", "ignored admission", "ignored mutation", "omitted binding", "foreign service", "selector escape", "creator replaced",
		"namespace replaced", "webhook revision changed", "same webhook with new resource version", "job namespace subresource omitted",
		"validating pod labels omitted", "validating legacy label omitted", "validating previous labels omitted",
		"mutating uses validating expression", "mutating CA differs",
	} {
		t.Run(mode, func(t *testing.T) {
			const namespace = "acc0123456789abcdefg"
			const namespaceUID UID = "10000000-0000-4000-8000-000000000001"
			const creatorUID UID = "10000000-0000-4000-8000-000000000002"
			const hookUID UID = "10000000-0000-4000-8000-000000000003"
			const mutationUID UID = "10000000-0000-4000-8000-000000000004"
			var credentialUses, webhookReads, mutationReads atomic.Int32
			var laterVersion atomic.Bool
			var owner atomic.Pointer[NativeJobAdmissionCoverage]
			api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "Bearer coverage-fixture" {
					w.WriteHeader(http.StatusForbidden)
					t.Error("readback did not use the exact bounded Kubernetes path and policy identity")
					return
				}
				var document map[string]any
				switch r.URL.Path {
				case "/api/v1/namespaces/" + namespace:
					uid := namespaceUID
					if mode == "namespace replaced" {
						uid = hookUID
					}
					document = map[string]any{"kind": "Namespace", "apiVersion": "v1", "metadata": map[string]any{
						"name": namespace, "uid": uid, "resourceVersion": "12"}, "status": map[string]string{"phase": "Active"}}
				case "/api/v1/namespaces/kube-system/serviceaccounts/job-controller":
					uid := creatorUID
					if mode == "creator replaced" {
						uid = hookUID
					}
					document = map[string]any{"kind": "ServiceAccount", "apiVersion": "v1", "metadata": map[string]any{
						"name": "job-controller", "namespace": "kube-system", "uid": uid, "resourceVersion": "15"}}
				case "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations/" + NativeJobWebhookConfiguration:
					job, pod := owner.Load().expectedHooks()
					job.ObjectSelector, pod.NamespaceSelector = json.RawMessage(`{}`), json.RawMessage(`{}`)
					revision := "17"
					if count := webhookReads.Add(1); mode == "webhook revision changed" && count == 2 || laterVersion.Load() {
						revision = "18"
					}
					switch mode {
					case "ignored admission":
						pod.FailurePolicy = "Ignore"
					case "omitted binding":
						pod.Rules = pod.Rules[:1]
					case "foreign service":
						pod.Client.Service.Name = "other-service"
					case "selector escape":
						pod.ObjectSelector = json.RawMessage(`{"matchLabels":{"skip":"false"}}`)
					case "job namespace subresource omitted":
						job.Rules[1].Resources = []string{"namespaces", "namespaces/status"}
					case "validating pod labels omitted":
						pod.MatchConditions[1].Expression = nativeJobPodMutationCEL + " || " + nativeOldJobPodOwnerCEL
					case "validating legacy label omitted":
						pod.MatchConditions[1].Expression = strings.Replace(pod.MatchConditions[1].Expression, " || 'controller-uid' in object.metadata.labels", "", 1)
					case "validating previous labels omitted":
						pod.MatchConditions[1].Expression = strings.TrimSuffix(pod.MatchConditions[1].Expression, " || (request.operation == 'UPDATE' && "+nativeOldJobPodLabelsCEL+")")
					}
					document = map[string]any{"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingWebhookConfiguration",
						"metadata": map[string]any{"name": NativeJobWebhookConfiguration, "uid": hookUID, "resourceVersion": revision},
						"webhooks": []any{job, pod, map[string]any{"name": "native-create.iori.pro-robotech.io"}}}
				case "/apis/admissionregistration.k8s.io/v1/mutatingwebhookconfigurations/" + NativeJobWebhookConfiguration:
					mutationReads.Add(1)
					pod := owner.Load().expectedMutation()
					switch mode {
					case "ignored mutation":
						pod.FailurePolicy = "Ignore"
					case "mutating uses validating expression":
						pod.MatchConditions[1].Expression = nativeJobPodValidationCEL
					case "mutating CA differs":
						pod.Client.CABundle = append(pod.Client.CABundle, '\n')
					}
					document = map[string]any{"apiVersion": "admissionregistration.k8s.io/v1", "kind": "MutatingWebhookConfiguration",
						"metadata": map[string]any{"name": NativeJobWebhookConfiguration, "uid": mutationUID, "resourceVersion": "21"},
						"webhooks": []any{pod, map[string]any{"name": "native-pod.iori.pro-robotech.io"}}}
				default:
					w.WriteHeader(http.StatusNotFound)
					t.Error("unexpected Kubernetes resource read")
					return
				}
				w.Header().Set("Content-Type", "application/json")
				if err := json.NewEncoder(w).Encode(document); err != nil {
					t.Error(err)
				}
			}))
			defer api.Close()
			roots := x509.NewCertPool()
			roots.AddCert(api.Certificate())
			ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw})
			observer, err := NewNativeJobAdmissionCoverage(NativeJobAdmissionCoverageConfig{Kubernetes: ProfileIdentityConfig{
				Origin: api.URL, ClusterID: "iori-kind", RootCAs: roots, Timeout: time.Second,
				Credentials: func(context.Context) (string, error) {
					credentialUses.Add(1)
					return "coverage-fixture", nil
				},
			}, InstallationID: "iori-mvp", ServiceNamespace: "prt-iori", ServiceName: "iori-controller-native-create", CABundle: ca, CreatorUID: creatorUID})
			if err != nil {
				t.Fatal(err)
			}
			owner.Store(observer)
			witness, err := observer.Confirm(t.Context(), namespace, namespaceUID)
			if mode != "installed" && mode != "same webhook with new resource version" {
				if !errors.Is(err, ErrProfileIdentityMismatch) || witness != (JobAdmissionSnapshot{}) {
					t.Fatalf("unconfirmed Job admission coverage: witness=%+v error=%v", witness, err)
				}
				return
			}
			if err != nil || credentialUses.Load() != 1 || webhookReads.Load() != 2 || mutationReads.Load() != 2 || witness.InstallationID != "iori-mvp" ||
				witness.Namespace != namespace || witness.NamespaceUID != string(namespaceUID) || witness.CreatorName != NativeJobPodCreator ||
				witness.CreatorUID != string(creatorUID) || len(witness.ProfileDigest) != 71 {
				t.Fatalf("invalid admission coverage: %+v %v", witness, err)
			}
			if mode == "same webhook with new resource version" {
				laterVersion.Store(true)
				again, err := observer.Confirm(t.Context(), namespace, namespaceUID)
				if err != nil || again.JobAdmissionActivation != witness.JobAdmissionActivation {
					t.Fatal("the same installed CA and policy changed the activation epoch")
				}
				if again == witness || !again.Matches(namespace, namespaceUID) || again.Matches(namespace, creatorUID) || again.Matches("acc1123456789abcdefg", namespaceUID) {
					t.Fatal("an in-flight activation lost the webhook revision or namespace lifetime")
				}
			}
		})
	}
}

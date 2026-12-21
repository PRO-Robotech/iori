// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

func TestNativeJobAdmissionCoverageRenderedHelm(t *testing.T) {
	path := os.Getenv("IORI_TEST_NATIVE_JOB_ADMISSION_FILE")
	if path == "" {
		t.Skip("run scripts/test-kind-native-job-runtime.py for the Helm admission fixture")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Activation struct {
			InstallationID string `json:"installationId"`
			ClusterID      string `json:"clusterId"`
			CreatorUID     UID    `json:"podCreatorUid"`
		}
		Creator    json.RawMessage
		Validating json.RawMessage
		Mutating   json.RawMessage
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}

	const namespace = "acc0123456789abcdefg"
	const namespaceUID UID = "10000000-0000-4000-8000-000000000001"
	mux := http.NewServeMux()
	api := httptest.NewTLSServer(mux)
	defer api.Close()
	roots := x509.NewCertPool()
	roots.AddCert(api.Certificate())
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw})
	serve := func(path string, document any) {
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer rendered-job-fixture" {
				http.Error(w, "unexpected read credential", http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(document); err != nil {
				t.Error(err)
			}
		})
	}
	serve("/api/v1/namespaces/"+namespace, map[string]any{
		"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{
			"name": namespace, "uid": namespaceUID, "resourceVersion": "1"}, "status": map[string]string{"phase": "Active"},
	})
	serve("/api/v1/namespaces/kube-system/serviceaccounts/job-controller", fixture.Creator)
	for _, item := range []struct {
		resource, uid string
		raw           json.RawMessage
	}{
		{"validatingwebhookconfigurations", "10000000-0000-4000-8000-000000000003", fixture.Validating},
		{"mutatingwebhookconfigurations", "10000000-0000-4000-8000-000000000004", fixture.Mutating},
	} {
		var document struct {
			APIVersion string           `json:"apiVersion"`
			Kind       string           `json:"kind"`
			Metadata   map[string]any   `json:"metadata"`
			Webhooks   []map[string]any `json:"webhooks"`
		}
		if err := json.Unmarshal(item.raw, &document); err != nil || document.Metadata == nil || len(document.Webhooks) == 0 {
			t.Fatalf("invalid rendered %s: %v", item.resource, err)
		}
		// Supply API-assigned metadata and the injected CA without changing the chart's webhook rules or CEL.
		document.Metadata["uid"], document.Metadata["resourceVersion"] = item.uid, "1"
		for _, hook := range document.Webhooks {
			client, ok := hook["clientConfig"].(map[string]any)
			if !ok {
				t.Fatalf("rendered webhook %v has no client config", hook["name"])
			}
			client["caBundle"] = ca
			for _, selector := range []string{"namespaceSelector", "objectSelector"} {
				if _, present := hook[selector]; !present {
					hook[selector] = map[string]any{}
				}
			}
		}
		serve("/apis/admissionregistration.k8s.io/v1/"+item.resource+"/"+NativeJobWebhookConfiguration, document)
	}

	observer, err := NewNativeJobAdmissionCoverage(NativeJobAdmissionCoverageConfig{Kubernetes: ProfileIdentityConfig{
		Origin: api.URL, ClusterID: fixture.Activation.ClusterID, RootCAs: roots, Timeout: time.Second,
		Credentials: func(context.Context) (string, error) { return "rendered-job-fixture", nil },
	}, InstallationID: fixture.Activation.InstallationID, ServiceNamespace: "prt-iori", ServiceName: NativeJobWebhookConfiguration,
		CABundle: ca, CreatorUID: fixture.Activation.CreatorUID})
	if err != nil {
		t.Fatal(err)
	}
	witness, err := observer.Confirm(t.Context(), namespace, namespaceUID)
	if err != nil || !witness.Matches(namespace, namespaceUID) || witness.CreatorName != NativeJobPodCreator ||
		witness.CreatorUID != string(fixture.Activation.CreatorUID) || witness.ProfileDigest == "" {
		t.Fatalf("production Confirm rejected the rendered Job admission coverage: witness=%+v error=%v", witness, err)
	}
}

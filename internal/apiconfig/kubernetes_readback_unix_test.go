//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
)

type deploymentObserverFunc func(context.Context, kubeobserve.RoutedDeploymentQuery) (kubeobserve.RoutedDeploymentObservation, error)

func (f deploymentObserverFunc) Observe(ctx context.Context, query kubeobserve.RoutedDeploymentQuery) (kubeobserve.RoutedDeploymentObservation, error) {
	return f(ctx, query)
}

func TestKubernetesReadbackRestrictsDirectReadsToStandaloneSlot(t *testing.T) {
	dir := protectedFixtureDir(t)
	caFile, caKey := writeTLSFiles(t, dir)
	listener := effectTestCertificate(t, dir, caFile, caKey, "slot-server", "spiffe://test/iori/slot", x509.ExtKeyUsageServerAuth, 2)
	cfg := map[string]any{
		"version": 1, "installationId": "installation", "targetId": "target", "timeout": "1s",
		"listener": workloadReadbackListener{
			CallerURI: "spiffe://test/iori/api",
			Listen: ControllerListener{
				Address: ":443", ClientCAFile: caFile, CertificateFile: listener.CertificateFile, KeyFile: listener.KeyFile,
			},
		},
		"kubernetes": samplerKubernetes{
			Origin: "https://kubernetes.default.svc", CAFile: caFile, TokenFile: dir + "/kube-token",
		},
		"slot": effectSlot{
			AccountID: "account", ProjectID: "project", ApplicationID: "app", EnvironmentID: "environment",
			ComponentID: "component", ClusterID: "cluster", NamespaceUID: "namespace", ServiceAccountUID: "service-account",
			DeploymentName: "environment", DeploymentUID: "deployment", SelectorLabels: map[string]string{"app": "app"},
		},
	}
	write := func(name string) string {
		t.Helper()
		raw, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return writeFile(t, dir, name, raw, 0400)
	}

	path := write("slot.json")
	server, release, err := OpenKubernetesReadback(t.Context(), path)
	if err != nil || server == nil || server.Handler == nil || release == nil {
		t.Fatalf("standalone readback could not open: %v", err)
	}
	release()
	if _, _, err := OpenKubernetesReadback(WithProxyAPIs(t.Context()), path); err == nil || !strings.Contains(err.Error(), "standalone adapter") {
		t.Fatalf("proxy did not reject fixed-slot readback: %v", err)
	}

	delete(cfg, "slot")
	cfg["fence"] = map[string]any{"controllerId": "controller", "install": map[string]any{
		"clusterId": "cluster", "systemAccountId": "system",
	}}
	if _, err := loadKubernetesReadbackConfiguration(write("legacy-fence.json")); err == nil ||
		!strings.Contains(err.Error(), "requires controller observations") {
		t.Fatalf("installation fence did not reject direct readback: %v", err)
	}
}

func TestInstallationFenceReadbackPreservesReaderPins(t *testing.T) {
	peers := []string{
		"spiffe://test/ns/prt-iori/sa/iori-api",
		"spiffe://test/ns/prt-iori/sa/iori-vault-projection-reconcile",
		"spiffe://test/ns/prt-iori/sa/iori-vault-projection-proof",
		"spiffe://test/ns/prt-iori/sa/iori-vault-workload-route",
		"spiffe://test/ns/prt-iori/sa/other",
	}
	for _, tc := range []struct {
		name   string
		count  int
		slot   *effectSlot
		caller string
		allow  bool
	}{
		{name: "one reader", count: 1, allow: true},
		{name: "two readers", count: 2, allow: true},
		{name: "four installed readers", count: 4, allow: true},
		{name: "no readers"},
		{name: "extra reader", count: 5},
		{name: "static slot", count: 4, slot: &effectSlot{}},
		{name: "static caller", count: 4, caller: peers[0]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pins := peers[:tc.count]
			cfg := deploymentReadbackConfiguration{
				Slot: tc.slot, Listener: workloadReadbackListener{CallerURI: tc.caller},
				Fence: &deploymentFenceReadback{Install: installationFenceReadback{ReaderURIs: pins}},
			}
			got, err := cfg.readerURIs()
			if tc.allow {
				if err != nil || !slices.Equal(got, pins) {
					t.Fatalf("installed reader pins were rejected or altered: %v, %v", got, err)
				}
			} else if err == nil || got != nil {
				t.Fatalf("invalid installation reader configuration was accepted: %v, %v", got, err)
			}
		})
	}
}

func TestKubernetesReadbackBindsCallerScopeAndImage(t *testing.T) {
	const peer = "spiffe://test/iori/api"
	now := time.Now().UTC()
	scope := deploymentReadbackScope{
		InstallationID: "installation", TargetID: "target", AccountID: "account", ProjectID: "project",
		ApplicationID: "app", EnvironmentID: "environment", ComponentID: "component", ClusterID: "cluster",
	}
	digest := "sha256:" + strings.Repeat("a", 64)
	request := deploymentReadbackRequest{
		Version: 1, Scope: scope, Generation: 2, Revision: 3, Replicas: 2,
		CommandMarker: "cmd-" + strings.Repeat("a", 64), ManifestReference: "registry.example/app@" + digest,
		LaunchPlanDigest: digest, ProfileDigest: "sha256:" + strings.Repeat("b", 64),
	}
	api := launchAdmissionTestPeer(t, peer, now.Add(time.Hour))
	controller := launchAdmissionTestPeer(t, "spiffe://test/iori/controller", now.Add(time.Hour))
	expired := launchAdmissionTestPeer(t, peer, now.Add(-time.Minute))
	for _, tc := range []struct {
		name, method, path string
		leaf               *x509.Certificate
		change             func(*deploymentReadbackRequest)
		want               int
	}{
		{"sealed report", http.MethodPost, deploymentReadbackPath, api, nil, 200},
		{"ordinary zero Ready", http.MethodPost, deploymentReadbackPath, api, func(r *deploymentReadbackRequest) { r.Ordinary = true }, 200},
		{"wrong identity", http.MethodPost, deploymentReadbackPath, controller, nil, 403},
		{"wrong ordinary identity", http.MethodPost, deploymentReadbackPath, controller, func(r *deploymentReadbackRequest) { r.Ordinary = true }, 403},
		{"expired identity", http.MethodPost, deploymentReadbackPath, expired, nil, 403},
		{"other environment", http.MethodPost, deploymentReadbackPath, api, func(r *deploymentReadbackRequest) { r.Scope.EnvironmentID = "other" }, 403},
		{"tag instead of manifest", http.MethodPost, deploymentReadbackPath, api, func(r *deploymentReadbackRequest) { r.ManifestReference = "registry.example/app:latest" }, 400},
		{"replica count cannot wrap", http.MethodPost, deploymentReadbackPath, api, func(r *deploymentReadbackRequest) { r.Replicas = 1<<32 + 2 }, 400},
		{"get is disabled", http.MethodGet, deploymentReadbackPath, api, nil, 405},
		{"query is not a selector", http.MethodPost, deploymentReadbackPath + "?namespace=other", api, nil, 404},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := request
			if tc.change != nil {
				tc.change(&input)
			}
			called := false
			observer := deploymentObserverFunc(func(_ context.Context, q kubeobserve.RoutedDeploymentQuery) (kubeobserve.RoutedDeploymentObservation, error) {
				called = true
				if q.CommandMarker != request.CommandMarker || q.ManifestReference != request.ManifestReference ||
					q.Replicas != 2 || q.AllowZeroReady != input.Ordinary || q.Annotations[launchadmission.GenerationAnnotation] != "2" ||
					q.Annotations[launchadmission.RevisionAnnotation] != "3" ||
					q.Annotations[launchadmission.ProfileDigestAnnotation] != request.ProfileDigest ||
					q.Annotations[launchadmission.LaunchPlanAnnotation] != request.LaunchPlanDigest {
					t.Fatalf("unexpected query: %+v", q)
				}
				return kubeobserve.RoutedDeploymentObservation{
					ObservedAt: now, ClusterID: "cluster", NamespaceUID: "namespace", DeploymentUID: "deployment",
					DeploymentResourceVersion: "deploy-version", ReplicaSetUID: "set", ReplicaSetResourceVersion: "set-version",
					Cohort: []kubeobserve.RoutedDeploymentPodVersion{
						{Name: "private-pod-name", UID: "pod-a", ResourceVersion: "version-a", Ready: !input.Ordinary},
						{UID: "pod-b", ResourceVersion: "version-b"},
					},
				}, nil
			})
			raw, err := json.Marshal(input)
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(tc.method, tc.path, bytes.NewReader(raw))
			req.Header.Set("Content-Type", "application/json")
			req.TLS = &tls.ConnectionState{
				HandshakeComplete: true, PeerCertificates: []*x509.Certificate{tc.leaf}, VerifiedChains: [][]*x509.Certificate{{tc.leaf}},
			}
			res := httptest.NewRecorder()
			deploymentReadbackHandler(scope, peer, observer).ServeHTTP(res, req)
			if res.Code != tc.want || called != (tc.want == http.StatusOK) || res.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("response: %d %s, contacted observer: %v", res.Code, res.Body, called)
			}
			if called {
				var reply deploymentReadbackResponse
				err := json.Unmarshal(res.Body.Bytes(), &reply)
				if err != nil || reply.Scope != scope || reply.Ordinary != input.Ordinary ||
					reply.ObservedAt != now.Format(time.RFC3339Nano) || reply.DeploymentUID != "deployment" ||
					len(reply.Pods) != 2 || reply.Pods[0].Ready == input.Ordinary || reply.Pods[1].Ready ||
					strings.Contains(res.Body.String(), "private-pod-name") {
					t.Fatalf("invalid deployment observation: %s (%v)", res.Body, err)
				}
			}
		})
	}
}

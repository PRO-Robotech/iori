//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

type deploymentObserverFunc func(context.Context, kubeobserve.RoutedDeploymentQuery) (kubeobserve.RoutedDeploymentObservation, error)

func (f deploymentObserverFunc) Observe(ctx context.Context, query kubeobserve.RoutedDeploymentQuery) (kubeobserve.RoutedDeploymentObservation, error) {
	return f(ctx, query)
}

func TestKubernetesReadbackRejectsDirectCredentialsInAllModes(t *testing.T) {
	const peer = "spiffe://test/iori/api"
	dir := protectedFixtureDir(t)
	write := func(t *testing.T, endpoint *workloadObservationEndpoint, extra map[string]any) string {
		t.Helper()
		data := map[string]any{"version": 1, "installationId": "iori-mvp", "targetId": "initial-workload", "timeout": "3s"}
		if endpoint != nil {
			data["controllerObservations"] = endpoint
			data["fence"] = map[string]any{"controllerId": "svaf64f2e840c05dbaf8",
				"install": installationFenceReadback{ClusterID: kindDeliveryCluster, SystemAccountID: "acc1a18042d81fb438d6", ReaderURIs: []string{peer}}}
		} else {
			data["listener"] = workloadReadbackListener{CallerURI: peer}
		}
		for k, v := range extra {
			data[k] = v
		}
		raw, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		return writeFile(t, dir, strings.ReplaceAll(t.Name(), "/", "-")+".json", raw, 0400)
	}
	remote := &workloadObservationEndpoint{NodeName: "iori-rollout-control-plane", Owner: ReadOwner{
		Origin: cnpgKindWriterFenceOrigin, PeerURI: cnpgKindWriterFenceServer,
		TLS: MTLS{CAFile: "/run/ca.crt", CertificateFile: "/run/client.crt", KeyFile: "/run/client.key"},
	}}
	local := &workloadObservationEndpoint{LocalController: true, NodeName: "iori-rollout-control-plane"}
	for _, source := range []struct {
		name     string
		endpoint *workloadObservationEndpoint
	}{
		{name: "published observations", endpoint: remote},
		{name: "partial Kind local controller", endpoint: local},
		{name: "retired direct profile"},
	} {
		t.Run(source.name, func(t *testing.T) {
			if source.endpoint != nil {
				got, err := loadKubernetesReadbackConfiguration(write(t, source.endpoint, nil))
				if err != nil || got.ControllerObservations == nil || *got.ControllerObservations != *source.endpoint {
					t.Fatalf("controller observation profile rejected: %v", err)
				}
			}
			jwt := map[string]any{"origin": "https://kubernetes.default.svc", "tokenFile": "/run/kube-token"}
			for name, fields := range map[string]map[string]any{
				"fixed slot":                    {"slot": map[string]any{}},
				"Kubernetes JWT":                {"kubernetes": jwt},
				"empty direct profile":          {"kubernetes": map[string]any{}},
				"fixed slot and Kubernetes JWT": {"slot": map[string]any{}, "kubernetes": jwt},
			} {
				t.Run(name, func(t *testing.T) {
					path := write(t, source.endpoint, fields)
					for _, ctx := range []context.Context{t.Context(), WithProxyAPIs(t.Context())} {
						if server, release, err := OpenKubernetesReadback(ctx, path); err == nil ||
							!strings.Contains(err.Error(), "unknown JSON property") || server != nil || release != nil {
							t.Fatalf("direct Kubernetes profile reached listener initialization: %v", err)
						}
					}
				})
			}
		})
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
		caller string
		allow  bool
	}{
		{name: "one reader", count: 1, allow: true},
		{name: "two readers", count: 2, allow: true},
		{name: "four installed readers", count: 4, allow: true},
		{name: "no readers"},
		{name: "extra reader", count: 5},
		{name: "static caller", count: 4, caller: peers[0]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pins := peers[:tc.count]
			cfg := deploymentReadbackConfiguration{
				Listener: workloadReadbackListener{CallerURI: tc.caller},
				Fence:    &deploymentFenceReadback{Install: installationFenceReadback{ReaderURIs: pins}},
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

type retiredDeploymentReadbackJournal struct{}

func (retiredDeploymentReadbackJournal) Read(context.Context, workloadfence.Key, string) (workloadfence.Snapshot, error) {
	return workloadfence.Snapshot{}, workloadfence.ErrUnavailable
}

func TestInstallationFenceReadbackRejectsRetiredDeploymentEndpoint(t *testing.T) {
	const peer = "spiffe://test/iori/api"
	reader, err := workloadfence.NewInstallationOpenFenceReader("installation", "target", "controller", "cluster",
		"acc00000000000000001", retiredDeploymentReadbackJournal{},
		func(context.Context, workloadfence.Key, workloadfence.Object) (workloadfence.ObjectState, error) {
			t.Fatal("retired endpoint contacted the infrastructure controller")
			return workloadfence.ObjectState{}, nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := effectreadback.NewInstallationOpenWorkloadFenceHandler([]string{peer}, reader, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	leaf := launchAdmissionTestPeer(t, peer, time.Now().Add(time.Hour))
	for _, tc := range []struct {
		path string
		want int
	}{
		{path: "/v1/kubernetes/deployment:observe", want: http.StatusNotFound},
		{path: "/v1/readback", want: http.StatusBadRequest},
	} {
		t.Run(tc.path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader("{}"))
			req.Header.Set("Content-Type", "application/json")
			req.TLS = &tls.ConnectionState{
				HandshakeComplete: true, PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}},
			}
			res := httptest.NewRecorder()
			handler.ServeHTTP(res, req)
			if res.Code != tc.want {
				t.Fatalf("response %d, want %d: %s", res.Code, tc.want, res.Body)
			}
		})
	}
}

func TestObserveFixedDeploymentBindsScopeAndImage(t *testing.T) {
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
	for _, tc := range []struct {
		name           string
		change         func(*deploymentReadbackRequest)
		foreignCluster bool
		observeErr     error
		cancel         bool
		want           error
		calls          int
	}{
		{name: "sealed report", calls: 1},
		{name: "ordinary zero Ready", change: func(r *deploymentReadbackRequest) { r.Ordinary = true }, calls: 1},
		{name: "unsupported version", change: func(r *deploymentReadbackRequest) { r.Version++ }, want: kubeobserve.ErrInvalidRoutedDeploymentQuery},
		{name: "other environment", change: func(r *deploymentReadbackRequest) { r.Scope.EnvironmentID = "other" }, want: workloadfence.ErrDenied},
		{name: "tag instead of manifest", change: func(r *deploymentReadbackRequest) { r.ManifestReference = "registry.example/app:latest" }, want: kubeobserve.ErrInvalidRoutedDeploymentQuery},
		{name: "replica count cannot wrap", change: func(r *deploymentReadbackRequest) { r.Replicas = 1<<32 + 2 }, want: kubeobserve.ErrInvalidRoutedDeploymentQuery},
		{name: "invalid generation", change: func(r *deploymentReadbackRequest) { r.Generation = 0 }, want: kubeobserve.ErrInvalidRoutedDeploymentQuery},
		{name: "invalid revision", change: func(r *deploymentReadbackRequest) { r.Revision = 0 }, want: kubeobserve.ErrInvalidRoutedDeploymentQuery},
		{name: "invalid plan digest", change: func(r *deploymentReadbackRequest) { r.LaunchPlanDigest = "invalid" }, want: kubeobserve.ErrInvalidRoutedDeploymentQuery},
		{name: "invalid profile digest", change: func(r *deploymentReadbackRequest) { r.ProfileDigest = "invalid" }, want: kubeobserve.ErrInvalidRoutedDeploymentQuery},
		{name: "observer rejects command marker", observeErr: kubeobserve.ErrInvalidRoutedDeploymentQuery, want: kubeobserve.ErrInvalidRoutedDeploymentQuery, calls: 1},
		{name: "observer unavailable", observeErr: errors.New("observer failed"), want: workloadfence.ErrUnavailable, calls: 1},
		{name: "foreign cluster observation", foreignCluster: true, want: workloadfence.ErrUnavailable, calls: 1},
		{name: "canceled before observation", cancel: true, want: context.Canceled},
		{name: "canceled during observation", cancel: true, want: context.Canceled, calls: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := request
			if tc.change != nil {
				tc.change(&input)
			}
			deadline := time.Now().Add(time.Second)
			ctx, cancel := context.WithDeadline(t.Context(), deadline)
			defer cancel()
			if tc.cancel && tc.calls == 0 {
				cancel()
			}
			calls := 0
			observer := deploymentObserverFunc(func(ctx context.Context, q kubeobserve.RoutedDeploymentQuery) (kubeobserve.RoutedDeploymentObservation, error) {
				calls++
				if got, ok := ctx.Deadline(); !ok || !got.Equal(deadline) {
					t.Fatalf("observer lost controller deadline: %v", got)
				}
				if q.CommandMarker != request.CommandMarker || q.ManifestReference != request.ManifestReference ||
					q.Replicas != 2 || q.AllowZeroReady != input.Ordinary || q.Annotations[launchadmission.GenerationAnnotation] != "2" ||
					q.Annotations[launchadmission.RevisionAnnotation] != "3" ||
					q.Annotations[launchadmission.ProfileDigestAnnotation] != request.ProfileDigest ||
					q.Annotations[launchadmission.LaunchPlanAnnotation] != request.LaunchPlanDigest {
					t.Fatalf("unexpected query: %+v", q)
				}
				cluster := scope.ClusterID
				if tc.foreignCluster {
					cluster = "foreign"
				}
				if tc.cancel {
					cancel()
				}
				return kubeobserve.RoutedDeploymentObservation{
					ObservedAt: now, ClusterID: cluster, NamespaceUID: "namespace", ServiceAccountUID: "service-account", DeploymentUID: "deployment",
					DeploymentResourceVersion: "deploy-version", ReplicaSetUID: "set", ReplicaSetResourceVersion: "set-version",
					Cohort: []kubeobserve.RoutedDeploymentPodVersion{
						{Name: "private-pod-name", UID: "pod-a", ResourceVersion: "version-a", Ready: !input.Ordinary},
						{UID: "pod-b", ResourceVersion: "version-b"},
					},
				}, tc.observeErr
			})
			reply, err := observeFixedDeployment(ctx, scope, input, observer)
			if !errors.Is(err, tc.want) || calls != tc.calls {
				t.Fatalf("observe returned %v with %d calls, want %v with %d calls", err, calls, tc.want, tc.calls)
			}
			if tc.want != nil {
				if reply.Version != 0 || reply.Pods != nil {
					t.Fatalf("failed observation returned facts: %+v", reply)
				}
				return
			}
			raw, err := json.Marshal(reply)
			if err != nil || reply.Scope != scope || reply.Ordinary != input.Ordinary ||
				reply.ObservedAt != now.Format(time.RFC3339Nano) || reply.DeploymentUID != "deployment" || reply.ServiceAccountUID != "service-account" ||
				len(reply.Pods) != 2 || reply.Pods[0].Ready == input.Ordinary || reply.Pods[1].Ready ||
				strings.Contains(string(raw), "private-pod-name") {
				t.Fatalf("invalid Deployment observation: %+v (%v)", reply, err)
			}
		})
	}
}

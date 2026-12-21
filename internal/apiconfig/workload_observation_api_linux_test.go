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
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/controlpull"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

func workloadFactFixture() workloadFactRequest {
	return workloadFactRequest{Version: 1, Nonce: "c4a97184-4806-4751-a227-cc2f1ad6cacf", ExpiresAt: time.Now().UTC().Add(2 * time.Second),
		Scope: workloadFactScope{Installation: "iori-mvp", Target: "initial-workload", Controller: "svaf64f2e840c05dbaf8",
			SystemAccount: "acc1a18042d81fb438d6", Cluster: "iori-kind", Node: "iori-rollout-control-plane"},
		Deployment: &workloadFactDeployment{NamespaceUID: "ns-a", DeploymentUID: "deployment-a", Address: store.Address{
			AccountID: "acc0123456789abcdefg", ProjectID: "project-a", ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-0123456789abcdefg"}}}
}

func TestWorkloadObservationThroughIndependentInfrastructureController(t *testing.T) {
	q := workloadFactFixture()
	key, object := q.objects()
	var reads atomic.Int32
	var stop atomic.Bool
	// Only the controller owns this credential and the Kubernetes origin.
	kube := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reads.Add(1)
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer fixture-token" || stop.Load() {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		const ns = "/api/v1/namespaces/acc0123456789abcdefg"
		w.Header().Set("Content-Type", "application/json")
		var body string
		switch r.RequestURI {
		case ns:
			body = `{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"acc0123456789abcdefg","uid":"ns-a","resourceVersion":"16"},"status":{"phase":"Active"}}`
		case ns + "/serviceaccounts/iap-0123456789abcdefg":
			body = `{"kind":"ServiceAccount","apiVersion":"v1","metadata":{"name":"iap-0123456789abcdefg","namespace":"acc0123456789abcdefg","uid":"sa-a","resourceVersion":"24"}}`
		case "/api/v1/nodes/iori-rollout-control-plane":
			body = `{"kind":"Node","apiVersion":"v1","metadata":{"name":"iori-rollout-control-plane","uid":"node-a","resourceVersion":"75"}}`
		case "/apis/apps/v1/namespaces/acc0123456789abcdefg/deployments/ien-0123456789abcdefg":
			const labels = `{"iori.pro-robotech.io/environment-id":"ien-0123456789abcdefg"}`
			body = `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"namespace":"acc0123456789abcdefg","name":"ien-0123456789abcdefg",
				"uid":"deployment-a","resourceVersion":"31","labels":` + labels + `,"annotations":{
				"` + kubeobserve.WorkloadGateAnnotation + `":"open-` + strings.Repeat("a", 64) + `",
				"` + kubeobserve.WorkloadCommandAnnotation + `":"none",
				"` + kubeobserve.WorkloadSlotIntentAnnotation + `":"sha256:` + strings.Repeat("b", 64) + `",
				"` + kubeobserve.WorkloadSlotNamespaceUIDAnnotation + `":"ns-a",
				"` + kubeobserve.WorkloadSlotServiceAccountUIDAnnotation + `":"sa-a"}},
				"spec":{"replicas":0,"selector":{"matchLabels":` + labels + `},"template":{"metadata":{"labels":` + labels + `},
				"spec":{"serviceAccountName":"iap-0123456789abcdefg"}}}}`
		default:
			t.Errorf("unexpected observation path %s", r.RequestURI)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	defer kube.Close()
	pool := x509.NewCertPool()
	pool.AddCert(kube.Certificate())
	reader, err := kubeobserve.NewInstallationWorkloadFenceReader(kubeobserve.ProfileIdentityConfig{
		ClusterID: q.Scope.Cluster, Origin: kube.URL, RootCAs: pool, Timeout: time.Second,
		Credentials: func(context.Context) (string, error) { return "fixture-token", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.CloseIdleConnections()
	controller := &infrastructureReconciler{workloads: &workloadFactReconciler{scope: q.Scope, physical: reader.Read, node: reader.ReadNodeUID}}
	tasks := startInfrastructureAPI(t, controller.reconcile)
	dir := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, dir)
	serverFiles := effectTestCertificate(t, dir, ca, caKey, "projection", cnpgKindWriterFenceServer, x509.ExtKeyUsageServerAuth, 1725, cnpgKindWriterFenceHost)
	server, err := ownerListener(ControllerListener{Address: cnpgKindWriterFenceAddress, CertificateFile: serverFiles.CertificateFile,
		KeyFile: serverFiles.KeyFile, ClientCAFile: ca}, "workload observations", 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	server.TLSConfig.MinVersion = tls.VersionTLS13
	live, cancel := context.WithCancel(t.Context())
	defer cancel()
	server.Handler = &workloadObservationAPI{lifetime: live, scope: q.Scope, tasks: tasks, slots: make(chan struct{}, 8)}
	socket := effectTestListener(t)
	effectTestServe(t, server, socket)
	roots, err := LoadRoots(ca)
	if err != nil {
		t.Fatal(err)
	}
	clientFor := func(name, uri string, serial int64) *workloadObservationClient {
		t.Helper()
		client, err := ownerhttp.New(ownerhttp.Config{Origin: "https://" + socket.Addr().String(), PeerURI: cnpgKindWriterFenceServer,
			Path: apiruntime.WorkloadObservationPath, ClientCertificate: orderAdmissionTestClientPair(t, dir, ca, caKey, name, uri, serial),
			RootCAs: roots, MinTLSVersion: tls.VersionTLS13, Timeout: 2 * time.Second, RequestLimit: workloadFactLimit,
			ResponseLimit: workloadFactLimit, CancelDialWithRequest: true})
		if err != nil {
			t.Fatal(err)
		}
		return &workloadObservationClient{scope: q.Scope, timeout: 2 * time.Second, post: client.PostStatus}
	}
	client := clientFor("proxy", apiruntime.WorkloadObservationCaller, 1726)
	s, err := client.physical(t.Context(), key, object)
	if err != nil || s.Object != object || s.ServiceAccountUID != "sa-a" || s.ResourceVersion != "31" || s.Command != "none" || reads.Load() != 4 {
		t.Fatalf("physical observation: %+v, %v (%d reads)", s, err, reads.Load())
	}
	if uid, err := client.node(t.Context(), q.Scope.Node); err != nil || uid != "node-a" || reads.Load() != 5 {
		t.Fatalf("node observation: %q, %v (%d reads)", uid, err, reads.Load())
	}
	writer := clientFor("writer", installationControllerProxyURI, 1727)
	if uid, err := writer.node(t.Context(), q.Scope.Node); err == nil || uid != "" {
		t.Fatal("accepted the Deployment writer")
	}
	if uid, err := client.node(t.Context(), "another-control-plane"); err == nil || uid != "" || reads.Load() != 5 {
		t.Fatal("allowed a cross-scope request to arrive at Kubernetes")
	}
	stop.Store(true)
	if uid, err := client.node(t.Context(), q.Scope.Node); err == nil || uid != "" || reads.Load() != 6 {
		t.Fatal("reused a previous observation after the controller lost access")
	}
	stop.Store(false)
	cancel()
	if state, err := client.physical(t.Context(), key, object); err == nil || state != (workloadfence.ObjectState{}) || reads.Load() != 6 {
		t.Fatal("used either a retired API or a direct fallback")
	}
}

func TestWorkloadFactControllerLimitsInput(t *testing.T) {
	base := workloadFactFixture()
	var calls int
	controller := &infrastructureReconciler{workloads: &workloadFactReconciler{
		scope: base.Scope,
		physical: func(context.Context, workloadfence.Key, workloadfence.Object) (workloadfence.ObjectState, error) {
			calls++
			return workloadfence.ObjectState{}, nil
		},
		node: func(context.Context, string) (kubeobserve.UID, error) { calls++; return "", nil },
	}}
	for _, tc := range []struct {
		name   string
		change func(*infrastructureRequest)
	}{
		{"service tenant", func(q *infrastructureRequest) { q.Workload.Deployment.Address.AccountID = base.Scope.SystemAccount }},
		{"wrong node", func(q *infrastructureRequest) {
			q.Workload.Deployment = nil
			q.Workload.Scope.Node = "other-control-plane"
		}},
		{"wrong controller", func(q *infrastructureRequest) { q.Workload.Scope.Controller = "sva0123456789abcdefg" }},
		{"foreign cluster", func(q *infrastructureRequest) { q.Workload.Scope.Cluster = "other" }},
		{"foreign target", func(q *infrastructureRequest) { q.Workload.Scope.Target = "other" }},
		{"wrong namespace", func(q *infrastructureRequest) { q.Workload.Deployment.Address.AccountID = "default" }},
		{"wrong application", func(q *infrastructureRequest) { q.Workload.Deployment.Address.ApplicationID = "default" }},
		{"alias UID", func(q *infrastructureRequest) {
			q.Workload.Deployment.NamespaceUID = q.Workload.Deployment.DeploymentUID
		}},
		{"late", func(q *infrastructureRequest) { q.Workload.ExpiresAt = time.Now().UTC() }},
		{"unbounded", func(q *infrastructureRequest) { q.Workload.ExpiresAt = time.Now().UTC().Add(time.Minute) }},
		{"extra field", func(q *infrastructureRequest) { q.Account = base.Deployment.Address.AccountID }},
		{"wrong operation", func(q *infrastructureRequest) { q.Operation = controlTenant }},
		{"no request", func(q *infrastructureRequest) { q.Workload = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			query := workloadFactFixture()
			q := infrastructureRequest{Operation: controlWorkload, Workload: &query}
			tc.change(&q)
			raw, err := json.Marshal(q)
			if err != nil {
				t.Fatal(err)
			}
			if reply, err := controller.reconcile(t.Context(), raw, nil); err == nil || reply != nil || calls != 0 {
				t.Fatal("invalid input reached a Kubernetes reader")
			}
		})
	}
}

func TestWorkloadFactRejectsSubstitutedAndExpiredPublications(t *testing.T) {
	base := workloadFactFixture()
	key, object := base.objects()
	var previous []byte
	client := &workloadObservationClient{scope: base.Scope, timeout: 2 * time.Second}
	for _, tc := range []struct {
		name   string
		change func(*workloadFactPublication)
	}{
		{"unbound", func(p *workloadFactPublication) { p.RequestSHA256[0] ^= 1 }},
		{"other UID", func(p *workloadFactPublication) { p.State.Object.UID = "replaced" }},
		{"no service account", func(p *workloadFactPublication) { p.State.ServiceAccountUID = "" }},
		{"mixed facts", func(p *workloadFactPublication) { p.NodeUID = "another" }},
		{"missing state", func(p *workloadFactPublication) { p.State = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client.post = func(_ context.Context, raw []byte) ([]byte, int, error) {
				var q workloadFactRequest
				if !decodeDatabaseOwnerPacket(raw, &q) {
					t.Fatal("bad request")
				}
				p := workloadFactPublication{RequestSHA256: q.digest(), State: &workloadfence.ObjectState{
					Object: object, ResourceVersion: "48", Gate: "open", Command: "none", ServiceAccountUID: "sa-a"}}
				if !p.matches(q, time.Now()) || p.matches(q, q.ExpiresAt) {
					t.Fatal("publication did not respect its deadline")
				}
				previous, _ = json.Marshal(p)
				tc.change(&p)
				out, err := json.Marshal(p)
				return out, http.StatusOK, err
			}
			if got, err := client.physical(t.Context(), key, object); err == nil || got != (workloadfence.ObjectState{}) {
				t.Fatal("invalid publication accepted")
			}
		})
	}
	client.post = func(context.Context, []byte) ([]byte, int, error) { return previous, 200, nil }
	if _, err := client.physical(t.Context(), key, object); !errors.Is(err, workloadfence.ErrUnavailable) {
		t.Fatal("prior publication replayed")
	}
	ctx, cancel := context.WithCancel(t.Context())
	client.post = func(context.Context, []byte) ([]byte, int, error) {
		t.Fatal("canceled work was dispatched")
		return nil, 0, nil
	}
	cancel()
	if _, err := client.physical(ctx, key, object); err == nil {
		t.Fatal("accepted canceled request")
	}
}

func TestWorkloadObservationCannotUseMixedControllerTasks(t *testing.T) {
	q := workloadFactFixture()
	controller := infrastructureReconciler{workloads: &workloadFactReconciler{scope: q.Scope}}
	raw, _ := json.Marshal(infrastructureRequest{Operation: controlWorkload, Workload: &q})
	var confirm controlpull.Confirm = func(context.Context, string, [32]byte) (string, time.Time, time.Time, error) {
		t.Fatal("SQL confirmation was called for a Kubernetes observation")
		return "", time.Time{}, time.Time{}, nil
	}
	if reply, err := controller.reconcile(t.Context(), raw, confirm); err == nil || reply != nil {
		t.Fatal("observation accepted the SQL confirmation capability")
	}
}

func TestWorkloadObservationProfileSeparatesDirectAndPublishedReads(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, dir)
	files := effectTestCertificate(t, dir, ca, caKey, "proxy", apiruntime.WorkloadObservationCaller, x509.ExtKeyUsageClientAuth, 1728)
	writer := effectTestCertificate(t, dir, ca, caKey, "writer", installationControllerProxyURI, x509.ExtKeyUsageClientAuth, 1729)
	s := workloadFactFixture().Scope
	profile := func() deploymentReadbackConfiguration {
		return deploymentReadbackConfiguration{Version: 1, Timeout: Duration(3 * time.Second), InstallationID: s.Installation, TargetID: s.Target,
			Fence: &deploymentFenceReadback{ControllerID: s.Controller,
				Install: installationFenceReadback{ClusterID: s.Cluster, SystemAccountID: s.SystemAccount}},
			ControllerObservations: &workloadObservationEndpoint{NodeName: s.Node, Owner: ReadOwner{
				Origin: cnpgKindWriterFenceOrigin, PeerURI: cnpgKindWriterFenceServer, TLS: files}}}
	}
	if client, err := profile().openWorkloadObservations(); err != nil || client.scope != s {
		t.Fatalf("installed controller profile: %v", err)
	}
	for _, tc := range []struct {
		name   string
		change func(*deploymentReadbackConfiguration)
	}{
		{"direct credential", func(p *deploymentReadbackConfiguration) {
			p.Kubernetes = &samplerKubernetes{TokenFile: "/run/kube-token"}
		}},
		{"empty direct profile", func(p *deploymentReadbackConfiguration) { p.Kubernetes = &samplerKubernetes{} }},
		{"fixed slot", func(p *deploymentReadbackConfiguration) { p.Slot = &effectSlot{} }},
		{"wrong origin", func(p *deploymentReadbackConfiguration) {
			p.ControllerObservations.Owner.Origin = "https://kubernetes.default.svc"
		}},
		{"wrong server", func(p *deploymentReadbackConfiguration) {
			p.ControllerObservations.Owner.PeerURI = installationProxyServerURI
		}},
		{"writer credentials", func(p *deploymentReadbackConfiguration) { p.ControllerObservations.Owner.TLS = writer }},
		{"missing controller", func(p *deploymentReadbackConfiguration) { p.Fence.ControllerID = "" }},
		{"absent API", func(p *deploymentReadbackConfiguration) { p.ControllerObservations = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := profile()
			tc.change(&cfg)
			if _, err := cfg.openWorkloadObservations(); err == nil {
				t.Fatal("invalid installation accepted")
			}
		})
	}
}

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
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

func workloadFactFixture() workloadFactRequest {
	return workloadFactRequest{Version: 1, Nonce: "c4a97184-4806-4751-a227-cc2f1ad6cacf", ExpiresAt: time.Now().UTC().Add(2 * time.Second),
		Scope: workloadFactScope{Installation: "iori-mvp", Target: "initial-workload", Controller: "svaf64f2e840c05dbaf8",
			SystemAccount: "acc1a18042d81fb438d6", Cluster: "iori-kind", Node: "iori-rollout-control-plane"},
		Deployment: &workloadFactDeployment{NamespaceUID: "ns-a", DeploymentUID: "deployment-a", Address: store.Address{
			AccountID: "acc0123456789abcdefg", ProjectID: "project-a", ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-0123456789abcdefg"}}}
}

func startWorkloadFactFixture(t *testing.T, q workloadFactRequest, kubeHandler http.Handler) *workloadObservationClient {
	t.Helper()
	clientFor, _ := serveWorkloadFactFixture(t, q, kubeHandler)
	return clientFor("proxy", apiruntime.WorkloadObservationCaller, 1726)
}

func serveWorkloadFactFixture(t *testing.T, q workloadFactRequest, kubeHandler http.Handler) (func(string, string, int64) *workloadObservationClient, context.CancelFunc) {
	t.Helper()
	kube := httptest.NewTLSServer(kubeHandler)
	t.Cleanup(kube.Close)
	pool := x509.NewCertPool()
	pool.AddCert(kube.Certificate())
	identity, err := kubeobserve.NewProfileIdentityReader(kubeobserve.ProfileIdentityConfig{
		ClusterID: q.Scope.Cluster, Origin: kube.URL, RootCAs: pool, Timeout: 3 * time.Second,
		Credentials: func(context.Context) (string, error) { return "fixture-token", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	reader := identity.InstallationFenceReader()
	t.Cleanup(reader.CloseIdleConnections)
	controller := &infrastructureReconciler{workloads: &workloadFactReconciler{scope: q.Scope, identity: identity, physical: reader.Read, node: reader.ReadNodeUID}}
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
	t.Cleanup(cancel)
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
			RootCAs: roots, MinTLSVersion: tls.VersionTLS13, Timeout: workloadContinuityLifetime, RequestLimit: workloadFactLimit,
			ResponseLimit: workloadResultLimit, CancelDialWithRequest: true})
		if err != nil {
			t.Fatal(err)
		}
		return &workloadObservationClient{scope: q.Scope, timeout: 2 * time.Second, post: client.PostStatus}
	}
	return clientFor, cancel
}

func TestWorkloadObservationThroughIndependentInfrastructureController(t *testing.T) {
	q := workloadFactFixture()
	key, object := q.objects()
	var reads atomic.Int32
	var stop, swapped, swapDuringRead, altered, watchChanged atomic.Bool
	var watchCalls atomic.Int32
	materialDigest := workloaddelivery.ProtectedMaterialDigest([]byte("profile-file"), []byte("trust-bundle"))
	configName := workloaddelivery.MaterialConfigMapName(materialDigest)
	// Only the controller owns this credential and the Kubernetes origin.
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			if swapped.Load() {
				body = strings.Replace(body, "sa-a", "sa-new", 1)
			}
		case ns + "/configmaps/" + configName:
			body = `{"kind":"ConfigMap","apiVersion":"v1","metadata":{"namespace":"acc0123456789abcdefg","name":"` + configName +
				`","uid":"config-a","resourceVersion":"87"},"immutable":true,"data":{"delivery.json":"profile-file","delivery-owner-ca.pem":"trust-bundle"}}`
			if altered.Load() {
				body = strings.Replace(body, "trust-bundle", "different-bundle", 1)
			}
		case ns + "/pods?allowWatchBookmarks=true&resourceVersion=91&timeoutSeconds=4&watch=true":
			watchCalls.Add(1)
			w.Header().Set("Content-Type", "application/json;stream=watch")
			body = `{"type":"MODIFIED","object":{"kind":"PartialObjectMetadata","apiVersion":"meta.k8s.io/v1",` +
				`"metadata":{"resourceVersion":"103","namespace":"acc0123456789abcdefg","name":"another","uid":"other","labels":{"example.org/worker":"test"}}}}` + "\n"
			if watchChanged.Load() {
				body = strings.NewReplacer("103", "94", `"uid":"other"`, `"uid":"pod-a"`).Replace(body)
			}
		case ns + "/pods?labelSelector=iori.pro-robotech.io%2Fenvironment-id%3Dien-0123456789abcdefg&limit=64",
			ns + "/pods?labelSelector=iori.pro-robotech.io%2Fenvironment-id%3Dien-0123456789abcdefg&limit=64&resourceVersion=91&resourceVersionMatch=Exact":
			if swapDuringRead.Load() {
				swapped.Store(true)
			}
			body = `{"kind":"PodList","apiVersion":"v1","metadata":{"resourceVersion":"91"},"items":[
				{"metadata":{"name":"notes-a","namespace":"acc0123456789abcdefg","uid":"pod-a","resourceVersion":"90",
				"labels":{"iori.pro-robotech.io/environment-id":"ien-0123456789abcdefg"}},
				"spec":{"serviceAccountName":"iap-0123456789abcdefg","nodeName":"iori-rollout-control-plane"},
				"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}]}}]}`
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
	})
	clientFor, cancel := serveWorkloadFactFixture(t, q, handler)
	client := clientFor("proxy", apiruntime.WorkloadObservationCaller, 1726)
	s, err := client.physical(t.Context(), key, object)
	if err != nil || s.Object != object || s.ServiceAccountUID != "sa-a" || s.ResourceVersion != "31" || s.Command != "none" || reads.Load() != 4 {
		t.Fatalf("physical observation: %+v, %v (%d reads)", s, err, reads.Load())
	}
	source, err := client.bind(key, object, "sa-a")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := source.CandidateUIDs(t.Context()); err != nil || len(got) != 1 || got[0] != "pod-a" || reads.Load() != 13 {
		t.Fatalf("candidate selection: %q, %v (%d reads)", got, err, reads.Load())
	}
	writer := clientFor("writer", installationControllerProxyURI, 1727)
	if _, err := writer.physical(t.Context(), key, object); err == nil || reads.Load() != 13 {
		t.Fatal("accepted the Deployment writer")
	}
	other := *client
	other.scope.Node = "another-control-plane"
	if _, err := other.physical(t.Context(), key, object); err == nil || reads.Load() != 13 {
		t.Fatal("allowed a cross-scope request to arrive at Kubernetes")
	}
	stop.Store(true)
	if got, err := source.CandidateUIDs(t.Context()); err == nil || got != nil || reads.Load() != 14 {
		t.Fatal("reused a previous observation after the controller lost access")
	}
	stop.Store(false)
	id := kubeobserve.ProfileIdentityQuery{ClusterID: q.Scope.Cluster, AccountID: key.Address.AccountID, ApplicationID: key.Address.ApplicationID,
		NamespaceUID: "ns-a", ServiceAccountUID: "sa-a"}
	o := nativeWorkloadObservation{workloadFacts: client}
	verifier, err := o.deliveryMaterialVerifier(key, object, id.ServiceAccountUID)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := verifier.VerifyDeliveryMaterial(t.Context(), id, materialDigest); err != nil || !ok {
		t.Fatalf("controller did not verify the delivery material: %v", err)
	}
	altered.Store(true)
	if ok, err := verifier.VerifyDeliveryMaterial(t.Context(), id, materialDigest); err != nil || ok {
		t.Fatalf("altered ConfigMap must return a mismatch: ok=%v, err=%v", ok, err)
	}
	before := reads.Load()
	id.ServiceAccountUID = "another"
	if ok, err := verifier.VerifyDeliveryMaterial(t.Context(), id, materialDigest); err == nil || ok || reads.Load() != before {
		t.Fatal("cross-account delivery material request reached the controller")
	}
	if err := source.ProvePodCollectionUnchanged(t.Context(), "91", "102"); err != nil || watchCalls.Load() != 1 {
		t.Fatalf("controller did not establish WATCH continuity: %v", err)
	}
	watchChanged.Store(true)
	if err := source.ProvePodCollectionUnchanged(t.Context(), "91", "102"); err == nil || watchCalls.Load() != 2 {
		t.Fatal("accepted a changed Pod collection")
	}
	swapDuringRead.Store(true)
	if got, err := source.CandidateUIDs(t.Context()); err == nil || got != nil {
		t.Fatal("accepted candidates after ServiceAccount recreation during LIST")
	}
	if err := source.ProvePodCollectionUnchanged(t.Context(), "91", "102"); err == nil || watchCalls.Load() != 2 {
		t.Fatal("opened WATCH across a replaced ServiceAccount")
	}
	before = reads.Load()
	cancel()
	if state, err := client.physical(t.Context(), key, object); err == nil || state != (workloadfence.ObjectState{}) || reads.Load() != before {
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
		{"no Deployment", func(q *infrastructureRequest) { q.Workload.Deployment = nil }},
		{"wrong node", func(q *infrastructureRequest) {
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
		{"mixed facts", func(p *workloadFactPublication) { p.Collection = &workloadCollectionResult{Confirmed: true} }},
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
	for _, fenceFirst := range []bool{true, false} {
		ctx := WithProxyAPIs(t.Context())
		first, second := profile(), profile()
		a, err := first.bindWorkloadObservations(ctx, fenceFirst)
		if err != nil || a == nil {
			t.Fatalf("first observer: %v", err)
		}
		if !fenceFirst && ValidateProxyAPIs(ctx) == nil {
			t.Fatal("accepted a guard without the workload fence")
		}
		b, err := second.bindWorkloadObservations(ctx, !fenceFirst)
		if err != nil || a != b || ValidateProxyAPIs(ctx) != nil {
			t.Fatalf("guard and fence did not share an observation source: %v", err)
		}
		other := profile()
		other.ControllerObservations.NodeName = "other-control-plane"
		if _, err := other.bindWorkloadObservations(ctx, false); err == nil {
			t.Fatal("accepted consumer for a different placement")
		}
		other = profile()
		other.ControllerObservations.Owner.TLS = writer
		if _, err := other.bindWorkloadObservations(ctx, false); err == nil {
			t.Fatal("accepted a different transport on an already opened source")
		}
		if _, err := (*deploymentReadbackConfiguration)(nil).bindWorkloadObservations(ctx, false); err == nil {
			t.Fatal("accepted a direct guard with a controller-backed fence")
		}
		third := profile()
		c, err := third.bindWorkloadObservations(WithProxyAPIs(t.Context()), true)
		if err != nil || c == a {
			t.Fatal("shared observation client between independent proxies")
		}
	}
	standalone := WithProxyAPIs(t.Context())
	if got, err := (*deploymentReadbackConfiguration)(nil).bindWorkloadObservations(standalone, false); got != nil || err != nil {
		t.Fatal("standalone guard requires no installed API")
	}
	mixed := profile()
	if _, err := mixed.bindWorkloadObservations(standalone, true); err == nil {
		t.Fatal("accepted a controller-backed fence after a direct guard")
	}
	foreign := nativeVaultWorkloadObservation{WorkloadFenceConfigFile: "/tmp/fence.json"}
	if _, err := foreign.workloadSource(t.Context(), s.Installation, s.Cluster); err == nil {
		t.Fatal("accepted an alternative installed fence path")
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

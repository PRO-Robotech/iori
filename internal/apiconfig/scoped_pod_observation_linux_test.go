// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/podshape"
	"github.com/PRO-Robotech/iori/internal/scopedruntime"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

// Drive a rendered Deployment through Guard mTLS, the API's control queue,
// the real Kubernetes reader and the controller's protected Metadata file.
func checkScopedPodEvidence(t *testing.T, fixture workloadFactRequest, saUID, name, uid, rsUID, shape string, launch *deploymentrender.ApprovedLaunch,
	resources map[string]json.RawMessage, list json.RawMessage) {
	t.Helper()
	const auditID = "3c6fa948-8a2e-4668-b1e5-aa9337aa6304"
	scope, d := fixture.Scope, fixture.Deployment
	addr := d.Address
	dir := protectedFixtureDir(t)
	podList := "/api/v1/namespaces/" + addr.AccountID + "/pods"
	var reads atomic.Int32
	var offline atomic.Bool
	kube := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reads.Add(1)
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer fixture-token" {
			t.Errorf("unexpected Kubernetes request %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if offline.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		raw := resources[r.URL.Path]
		if r.URL.Path == podList {
			if r.URL.Query().Get("labelSelector") != assignmentWorkloadEnvironmentLabel+"="+addr.EnvironmentID {
				t.Errorf("unexpected Pod selector %s", r.URL)
			}
			raw = list
		}
		if raw == nil {
			t.Errorf("unexpected Kubernetes path %s", r.URL)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	}))
	defer kube.Close()
	roots := writeFile(t, dir, "controller-ca.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: kube.Certificate().Raw}), 0444)
	token := writeFile(t, dir, "controller-token", []byte("fixture-token"), 0400)
	audit := &scopedPodAudit{WebhookName: "validate.launcher.iori.example", PodCreator: "system:serviceaccount:kube-system:replicaset-controller"}
	event := fmt.Sprintf(`{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","stage":"ResponseComplete","verb":"create","auditID":%q,"requestURI":%q,"requestReceivedTimestamp":"2026-12-02T12:00:00Z","stageTimestamp":"2026-12-02T12:00:01Z","user":{"username":%q},"objectRef":{"resource":"pods","namespace":%q},"responseStatus":{"code":201},"annotations":{%q:%q}}`,
		auditID, podList, audit.PodCreator, addr.AccountID, audit.WebhookName+"/"+podshape.AuditAnnotationKeyForPod(uid), shape)
	auditPath := writeFile(t, dir, "controller-audit.jsonl", []byte(event+"\n"), 0440)
	ca, caKey := writeTLSFiles(t, dir)
	pair := effectTestCertificate(t, dir, ca, caKey, "guard-evidence", deliveryScopedGuardCaller, x509.ExtKeyUsageClientAuth, 8101)
	loaded, err := pair.Load()
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(loaded.Certificates[0].Leaf.RawSubjectPublicKeyInfo)
	slot := effectSlot{AccountID: addr.AccountID, ProjectID: addr.ProjectID, ApplicationID: addr.ApplicationID,
		EnvironmentID: addr.EnvironmentID, ClusterID: scope.Cluster, ComponentID: "worker", NamespaceUID: d.NamespaceUID,
		ServiceAccountUID: saUID, DeploymentName: addr.EnvironmentID, DeploymentUID: d.DeploymentUID, SelectorLabels: launch.SelectorLabels()}
	grant := deliveryReader{Caller: deliveryScopedGuardCaller, SPKI: hex.EncodeToString(pin[:]), Target: scope.Target,
		Account: addr.AccountID, Application: addr.ApplicationID, NamespaceUID: d.NamespaceUID, ServiceAccountUID: saUID,
		Deployment: &scopedPodGrant{Project: addr.ProjectID, Environment: addr.EnvironmentID, Component: "worker",
			Name: addr.EnvironmentID, UID: d.DeploymentUID, Selector: launch.SelectorLabels()}}
	cfg := Config{VaultProjectionAuthority: &VaultProjectionAuthorityConfig{}, WorkloadObservations: &workloadObservationSettings{MaterialReaders: []deliveryReader{grant}, PodAudit: audit}}
	readers, err := cfg.deliveryReaderGrants(scope)
	if err != nil {
		t.Fatal("grants", err)
	}
	sources, err := openControllerPodReaders(audit, readers, kube.URL, roots, token, auditPath)
	if err != nil {
		t.Fatal("sources", err)
	}
	facts, closeFacts, err := openWorkloadFactReconciler(scope, kube.URL, roots, token)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFacts()
	ctrl := infrastructureReconciler{workloads: facts, readers: readers, podReaders: sources}
	tasks := startInfrastructureAPI(t, ctrl.reconcile)
	live, stop := context.WithCancel(t.Context())
	defer stop()
	serverTLS := effectTestCertificate(t, dir, ca, caKey, "evidence-central", cnpgKindWriterFenceServer, x509.ExtKeyUsageServerAuth, 8102, cnpgKindWriterFenceHost)
	server, err := ownerListener(ControllerListener{Address: cnpgKindWriterFenceAddress, CertificateFile: serverTLS.CertificateFile,
		KeyFile: serverTLS.KeyFile, ClientCAFile: ca}, "scoped observations", 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	server.TLSConfig.MinVersion = tls.VersionTLS13
	server.Handler = &workloadObservationAPI{lifetime: live, scope: scope, tasks: tasks, readers: readers, slots: make(chan struct{}, 8)}
	sock := effectTestListener(t)
	effectTestServe(t, server, sock)
	owner := ReadOwner{Origin: "https://" + sock.Addr().String(), PeerURI: cnpgKindWriterFenceServer, TLS: pair}
	open := func(s effectSlot) scopedruntime.PodEvidenceReader {
		reader, err := openScopedPodEvidence(owner, 3*time.Second, scope.Installation, scope.Target, s)
		if err != nil {
			t.Fatal(err)
		}
		return reader
	}
	reader := open(slot)
	if reads.Load() != 0 {
		t.Fatal("Kubernetes accessed at startup")
	}
	q := workloadfederation.ApprovalQuery{PodName: name, PodUID: uid}
	evidence, err := reader(t.Context(), q, launch)
	if err != nil || evidence == nil || evidence.AuditID != auditID || evidence.TemplateDigest != shape ||
		evidence.PodResourceVersion != "90" || string(evidence.ReplicaSet.UID) != rsUID ||
		evidence.Deployment.ResourceVersion != "31" || evidence.Deployment.ReplicaSetResourceVersion != "32" || reads.Load() == 0 {
		t.Fatalf("scoped Pod evidence = %+v err=%v reads=%d", evidence, err, reads.Load())
	}
	before := reads.Load()
	wrong := slot
	wrong.ComponentID = "sibling"
	if e, err := open(wrong)(t.Context(), q, launch); err == nil || e != nil || reads.Load() != before {
		t.Fatal("different component reached Kubernetes")
	}
	other := q
	other.PodUID = "0c89d9c6-d071-4ad1-8303-3428b2bd0672"
	if e, err := reader(t.Context(), other, launch); err != nil || e != nil {
		t.Fatalf("reused Pod name yielded %+v, %v", e, err)
	}
	offline.Store(true)
	if e, err := reader(t.Context(), q, launch); !errors.Is(err, workloadfence.ErrUnavailable) || e != nil {
		t.Fatalf("reused decision after Kubernetes failure %v, %v", e, err)
	}
	offline.Store(false)
	if err := os.Rename(auditPath, auditPath+".closed"); err != nil {
		t.Fatal(err)
	}
	if e, err := reader(t.Context(), q, launch); !errors.Is(err, workloadfence.ErrUnavailable) || e != nil {
		t.Fatalf("missing audit produced decision %v, %v", e, err)
	}
	stop()
	before = reads.Load()
	if e, err := reader(t.Context(), q, launch); !errors.Is(err, workloadfence.ErrUnavailable) || e != nil || reads.Load() != before {
		t.Fatal("Guard fell back to direct observation")
	}
}

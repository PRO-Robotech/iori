//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/jobadmission"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

func TestOpenJobEffectOwnerIsolatesItsThreeTLSListeners(t *testing.T) {
	directory := protectedFixtureDir(t)
	database := effectTestDatabase(t, directory, "iori_job_effect_startup_test", "iori_job_effect_startup_login",
		"iori_job_ledger_runtime", "20261205130000_job_ledger.sql", "20261205140000_job_outcomes.sql", "20261213020000_job_fence_dispatch.sql")
	caFile, caKey := writeTLSFiles(t, directory)
	server := effectTestCertificate(t, directory, caFile, caKey, "job-server", effectTestServerURI, x509.ExtKeyUsageServerAuth, 2)
	issue := func(name, uri string, serial int64) MTLS {
		return effectTestCertificate(t, directory, caFile, caKey, name, uri, x509.ExtKeyUsageClientAuth, serial)
	}
	const apiServerURI = "spiffe://installed.test/kubernetes/apiserver"
	controlCert := issue("job-control", effectTestControlURI, 3)
	readCert := issue("job-read", effectTestReaderURI, 4)
	apiServerCert := issue("job-apiserver", apiServerURI, 5)
	getTargetCert := issue("job-target", "spiffe://installed.test/client/get-target", 6)
	platformCert := issue("job-platform", "spiffe://installed.test/client/job-platform", 7)
	walCert := issue("job-wal", "spiffe://installed.test/client/job-wal", 8)
	listen := func(l net.Listener) ControllerListener {
		return ControllerListener{Address: l.Addr().String(), CertificateFile: server.CertificateFile, KeyFile: server.KeyFile, ClientCAFile: caFile}
	}
	controlListener, readListener, webhookListener := effectTestListener(t), effectTestListener(t), effectTestListener(t)
	serverTLS, err := server.Load()
	if err != nil {
		t.Fatal(err)
	}
	var kubeCalls atomic.Int32
	var namespaceReplaced atomic.Bool
	kube := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kubeCalls.Add(1)
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/namespaces/"+effectTestAccount ||
			r.Header.Get("Authorization") != "Bearer fixture-writer" {
			t.Errorf("unexpected Kubernetes admission call: %s %s", r.Method, r.URL.Path)
			http.Error(w, "bad fixture request", 400)
			return
		}
		if !namespaceReplaced.Load() {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"kind":"Namespace","apiVersion":"v1","metadata":{"name":%q,"uid":"replacement-namespace","resourceVersion":"17"},"status":{"phase":"Active"}}`, effectTestAccount)
	}))
	kube.TLS = serverTLS
	kube.StartTLS()
	t.Cleanup(kube.Close)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	localReader, localWebhook := listen(readListener), listen(webhookListener)
	dependency := func(name string, cert MTLS) ReadOwner {
		return ReadOwner{Origin: "https://127.0.0.1:1", PeerURI: "spiffe://installed.test/owner/" + name, TLS: cert}
	}
	slot := jobOwnerSlot{AccountID: effectTestAccount, ProjectID: "project-a", ApplicationID: effectTestApplication,
		EnvironmentID: effectTestEnvironment, ClusterID: "cluster-a", NamespaceUID: "namespace-a",
		SelectorLabels: map[string]string{"iori": "managed"}}
	platform := dependency("job-platform", platformCert)
	config := map[string]any{
		"version": 1, "installationId": "installed", "ownerId": "job-owner", "targetId": "job-target", "timeout": "3s",
		"control": listen(controlListener),
		"reader": jobOwnerListener{Address: localReader.Address, CertificateFile: localReader.CertificateFile,
			KeyFile: localReader.KeyFile, ClientCAFile: localReader.ClientCAFile, PeerURI: effectTestReaderURI},
		"webhook": jobAdmissionProfile{Address: localWebhook.Address, CertificateFile: localWebhook.CertificateFile,
			KeyFile: localWebhook.KeyFile, ClientCAFile: localWebhook.ClientCAFile, PeerURI: apiServerURI,
			Writer: jobadmission.Identity{Username: "system:serviceaccount:system:job-writer"}, StatusWriter: jobadmission.Identity{Username: "system:serviceaccount:kube-system:job-controller"}},
		"controller": effectController{ID: "controller-a", ControlPeerURI: effectTestControlURI,
			Connection: dependency("get-target", getTargetCert), PrivateAudience: "iori-private",
			BearerFile: writeFile(t, directory, "job-controller-token", []byte("fixture-controller"), 0400)},
		"slot": slot,
		"kubernetes": jobOwnerKubernetes{Origin: kube.URL, CAFile: caFile,
			TokenFile:     writeFile(t, directory, "job-writer-token", []byte("fixture-writer"), 0400),
			ReadTokenFile: writeFile(t, directory, "job-reader-token", []byte("fixture-reader"), 0400),
			SentinelImage: "registry.test/fence@sha256:" + strings.Repeat("1", 64)},
		"authority": jobAuthorityProfile{Origin: platform.Origin, PeerURI: platform.PeerURI, TLS: platform.TLS,
			Path: "/internal/job-platform/v1:observe"},
		"proofs": AssignmentProof{Audience: "installation-a", Keys: []ProofKey[FenceScope]{{
			Issuer: "owner-a", KeyID: "key-a", PublicKey: base64.RawURLEncoding.EncodeToString(public),
			Scopes: []FenceScope{{Kind: "jobs", TargetID: "job-target", Mechanism: "fenced_at_owner"}},
		}}},
		"signer":   effectSigner{Issuer: "owner-a", KeyID: "key-a", SeedFile: writeFile(t, directory, "job-signer", private.Seed(), 0400)},
		"database": database,
		"wal":      map[string]any{"owner": dependency("job-wal", walCert), "timeout": "2s"},
	}
	profile := func(name string) string {
		t.Helper()
		raw, err := json.Marshal(config)
		if err != nil {
			t.Fatal(err)
		}
		return writeFile(t, directory, name, raw, 0600)
	}
	validWAL := config["wal"]
	config["wal"] = map[string]any{"owner": dependency("job-wal", controlCert), "timeout": "2s"}
	if _, _, _, release, err := OpenJobEffectOwner(t.Context(), profile("job-owner-shared-wal-identity.json")); err == nil ||
		release != nil || !strings.Contains(err.Error(), "Job WAL client") {
		if release != nil {
			release()
		}
		t.Fatalf("Job owner accepted a reused control identity for WAL: %v", err)
	}
	config["wal"] = validWAL
	control, reader, webhook, release, err := OpenJobEffectOwner(t.Context(), profile("job-owner.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(release)
	if kubeCalls.Load() != 0 {
		t.Fatalf("startup made %d Kubernetes requests", kubeCalls.Load())
	}
	effectTestServe(t, control, controlListener)
	effectTestServe(t, reader, readListener)
	effectTestServe(t, webhook, webhookListener)
	roots, err := LoadRoots(caFile)
	if err != nil {
		t.Fatal(err)
	}
	deleteNamespace := fmt.Sprintf(`{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"uid":"test-review","kind":{"version":"v1","kind":"Namespace"},"resource":{"version":"v1","resource":"namespaces"},"name":%q,"namespace":%q,"operation":"DELETE","userInfo":{"username":"system:admin"},"oldObject":{"kind":"Namespace","apiVersion":"v1","metadata":{"name":%q,"uid":"namespace-a"},"status":{"phase":"Active"}}}}`,
		effectTestAccount, effectTestAccount, effectTestAccount)
	createJob := fmt.Sprintf(`{
		"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview",
		"request":{
			"uid":"job-review","operation":"CREATE","name":%[1]q,"namespace":%[2]q,
			"kind":{"group":"batch","version":"v1","kind":"Job"},
			"resource":{"group":"batch","version":"v1","resource":"jobs"},
			"userInfo":{"username":"system:serviceaccount:system:job-writer"},
			"object":{"apiVersion":"batch/v1","kind":"Job",
				"metadata":{"name":%[1]q,"namespace":%[2]q,"uid":"job-a","generation":1,"labels":{"iori":"managed"},
					"finalizers":[%[4]q],"annotations":{%[5]q:%[3]q,%[6]q:"run",%[7]q:"namespace-a"}},
				"spec":{"suspend":false,"parallelism":1,"completions":1,"backoffLimit":0,
					"completionMode":"NonIndexed","manualSelector":false,"podReplacementPolicy":"Failed",
					"selector":{"matchLabels":{"batch.kubernetes.io/controller-uid":"job-a"}},
					"template":{"metadata":{"labels":{"batch.kubernetes.io/controller-uid":"job-a","controller-uid":"job-a",
						"batch.kubernetes.io/job-name":%[1]q,"job-name":%[1]q}},
						"spec":{"restartPolicy":"Never","serviceAccountName":%[8]q,"automountServiceAccountToken":false,
							"containers":[{"name":"app","image":%[9]q}]}}},
				"status":{}}
		}
	}`, "iori-job-"+strings.Repeat("a", 52), effectTestAccount, "run-"+strings.Repeat("b", 64),
		kubeobserve.JobRetentionFinalizer, kubeobserve.JobCommandAnnotation, kubeobserve.JobKindAnnotation,
		kubeobserve.JobNamespaceUIDAnnotation, effectTestApplication, "registry.test/job@sha256:"+strings.Repeat("1", 64))
	for _, probe := range []struct {
		name, address, path, body, match string
		client                           MTLS
		status                           int
		replaceNamespace                 bool
	}{
		{"control accepts controller", control.Addr, "/v1/control", "{}", "invalid job effect request", controlCert, 400, false},
		{"control denies readback at TLS", control.Addr, "/v1/control", "{}", "", readCert, 0, false},
		{"reader accepts Iori", reader.Addr, "/v1/readback", "{}", "invalid job readback request", readCert, 400, false},
		{"reader denies controller at TLS", reader.Addr, "/v1/readback", "{}", "", controlCert, 0, false},
		{"webhook protects pinned namespace", webhook.Addr, "/v1/admission", deleteNamespace, `"allowed":false`, apiServerCert, 200, false},
		{"webhook denies Iori at TLS", webhook.Addr, "/v1/admission", deleteNamespace, "", readCert, 0, false},
		{"webhook requires kube-apiserver certificate", webhook.Addr, "/v1/admission", deleteNamespace, "", MTLS{}, 0, false},
		{"webhook checks unavailable namespace during admission", webhook.Addr, "/v1/admission", createJob, "the active arbitration namespace unavailable", apiServerCert, 200, false},
		{"webhook rejects replaced namespace during admission", webhook.Addr, "/v1/admission", createJob, "the active arbitration namespace did not match", apiServerCert, 200, true},
	} {
		t.Run(probe.name, func(t *testing.T) {
			namespaceReplaced.Store(probe.replaceNamespace)
			config := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
			if probe.client.CertificateFile != "" {
				config, err = probe.client.Load()
				if err != nil {
					t.Fatal(err)
				}
			}
			transport := &http.Transport{TLSClientConfig: config}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
			response, err := client.Post("https://"+probe.address+probe.path, "application/json", strings.NewReader(probe.body))
			if err != nil && probe.status == 0 {
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if err != nil || response.StatusCode != probe.status || !strings.Contains(string(body), probe.match) {
				t.Fatalf("HTTP %d, body %q, error %v", response.StatusCode, body, err)
			}
		})
	}
	if kubeCalls.Load() != 2 {
		t.Fatalf("the two protected Job admission requests made %d Kubernetes reads", kubeCalls.Load())
	}
	delete(config, "webhook")
	control, reader, webhook, secondRelease, err := OpenJobEffectOwner(t.Context(), profile("job-owner-shared-webhook.json"))
	if secondRelease != nil {
		defer secondRelease()
	}
	if err != nil || control == nil || reader == nil || webhook != nil {
		t.Fatalf("environment using the established namespace webhook: %v", err)
	}
	if kubeCalls.Load() != 2 {
		t.Fatalf("shared webhook owner startup made %d Kubernetes requests", kubeCalls.Load()-2)
	}
}

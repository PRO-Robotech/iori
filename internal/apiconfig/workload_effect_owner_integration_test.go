//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	effectTestAccount     = "account-a"
	effectTestApplication = "iap-0123456789abcdefg"
	effectTestEnvironment = "ien-0123456789abcdefg"
	effectTestControlURI  = "spiffe://installed.test/controller/control"
	effectTestReaderURI   = "spiffe://installed.test/owner/readback"
	effectTestRetireURI   = "spiffe://installed.test/owner/retirement"
	effectTestServerURI   = "spiffe://installed.test/owner/server"
)

func TestOpenWorkloadEffectOwnerTLS(t *testing.T) {
	directory := protectedFixtureDir(t)
	database := effectTestDatabase(t, directory, "iori_workload_effect_startup_test", "iori_effect_startup_login",
		"iori_workload_fence_runtime", "20261205082600_workload_fence.sql")
	caFile, caKey := writeTLSFiles(t, directory)
	server := effectTestCertificate(t, directory, caFile, caKey, "server", effectTestServerURI, x509.ExtKeyUsageServerAuth, 2)
	reader := effectTestCertificate(t, directory, caFile, caKey, "reader", effectTestReaderURI, x509.ExtKeyUsageClientAuth, 3)
	controller := effectTestCertificate(t, directory, caFile, caKey, "control", effectTestControlURI, x509.ExtKeyUsageClientAuth, 4)
	target := effectTestCertificate(t, directory, caFile, caKey, "target", "spiffe://installed.test/controller/target", x509.ExtKeyUsageClientAuth, 5)
	renderer := effectTestCertificate(t, directory, caFile, caKey, "render", "spiffe://installed.test/owner/render", x509.ExtKeyUsageClientAuth, 6)
	retirement := effectTestCertificate(t, directory, caFile, caKey, "retirement", effectTestRetireURI, x509.ExtKeyUsageClientAuth, 7)
	const runtimeURI = "spiffe://installed.test/owner/retirement-runtime"
	runtimeOwner := effectTestCertificate(t, directory, caFile, caKey, "runtime-owner", runtimeURI, x509.ExtKeyUsageServerAuth, 8)
	runtimeClient := effectTestCertificate(t, directory, caFile, caKey, "runtime-client", "spiffe://installed.test/client/retirement-runtime", x509.ExtKeyUsageClientAuth, 9)
	roots, err := LoadRoots(caFile)
	if err != nil {
		t.Fatal(err)
	}
	serverTLS, err := server.Load()
	if err != nil {
		t.Fatal(err)
	}
	controllerListener, readerListener := effectTestListener(t), effectTestListener(t)
	listen := func(l net.Listener) ControllerListener {
		return ControllerListener{Address: l.Addr().String(), CertificateFile: server.CertificateFile,
			KeyFile: server.KeyFile, ClientCAFile: caFile}
	}
	var kubeCalls, deploymentCalls atomic.Int32
	var kubeAvailable, replacedServiceAccount atomic.Bool
	kubernetes := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kubeCalls.Add(1)
		if !kubeAvailable.Load() {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		if r.URL.Path == "/apis/apps/v1/namespaces/"+effectTestAccount+"/deployments/worker" {
			deploymentCalls.Add(1)
		}
		serviceAccountUID := "sa-a"
		if replacedServiceAccount.Load() {
			serviceAccountUID = "replaced-sa"
		}
		effectTestKubernetes(t, w, r, serviceAccountUID)
	}))
	kubernetes.TLS = serverTLS
	kubernetes.StartTLS()
	t.Cleanup(kubernetes.Close)
	runtimeTLS, err := runtimeOwner.Load()
	if err != nil {
		t.Fatal(err)
	}
	runtimeTLS.ClientAuth, runtimeTLS.ClientCAs = tls.RequireAndVerifyClientCert, roots
	runtime := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("runtime authority called without a committed Kubernetes retirement")
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	runtime.TLS = runtimeTLS
	runtime.StartTLS()
	t.Cleanup(runtime.Close)

	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := "sha256:" + strings.Repeat("a", 64)
	protectedTarget := store.FenceTarget{Kind: "workloads", TargetID: "slot-a"}
	_, protectedDigest, valid := store.CanonicalFenceTargets([]store.FenceTarget{protectedTarget})
	if !valid {
		t.Fatal("invalid fixture fence target")
	}
	revision := int64(1)
	targetAPI := &accountDiscoveryFixture{target: &ioriv1.ControllerTarget{
		Target: &ioriv1.ControllerTargetSummary{Mode: "active", Generation: 1, Revision: &revision,
			Address: &ioriv1.EnvironmentAddress{AccountId: effectTestAccount, ProjectId: "project-a",
				ApplicationId: effectTestApplication, EnvironmentId: effectTestEnvironment}},
		Current:   &ioriv1.SpecSnapshot{Revision: revision, SpecDigest: digest, Spec: &ioriv1.ApplicationSpec{}},
		PlanState: "usable", ProtectedTargetsDigest: protectedDigest,
		ProtectedTargets: []*ioriv1.FenceTarget{{Kind: protectedTarget.Kind, TargetId: protectedTarget.TargetID}},
	}}
	targetAPI.targetVisible.Store(true)
	targetListener := effectTestListener(t)
	targetTLS := serverTLS.Clone()
	targetTLS.ClientAuth, targetTLS.ClientCAs = tls.RequireAndVerifyClientCert, roots
	targetServer := grpc.NewServer(grpc.Creds(credentials.NewTLS(targetTLS)))
	ioriv1.RegisterInternalControllerServiceServer(targetServer, targetAPI)
	go func() { _ = targetServer.Serve(targetListener) }()
	t.Cleanup(targetServer.Stop)

	dependency := ReadOwner{Origin: "https://127.0.0.1:1", PeerURI: effectTestServerURI, TLS: renderer}
	slot := effectSlot{AccountID: effectTestAccount, ProjectID: "project-a", ApplicationID: effectTestApplication,
		EnvironmentID: effectTestEnvironment, ComponentID: "worker", ClusterID: "cluster-a", NamespaceUID: "namespace-a",
		ServiceAccountUID: "sa-a", DeploymentName: "worker", DeploymentUID: "deployment-a", SelectorLabels: map[string]string{"app": "worker"}}
	config := map[string]any{
		"version": 1, "installationId": "installed", "ownerId": "effect-owner", "targetId": "slot-a", "timeout": "3s",
		"reader": listen(readerListener), "control": listen(controllerListener),
		"readers": []effectreadback.WorkloadPlanPeer{{PeerURI: effectTestReaderURI,
			Scopes: []effectreadback.WorkloadOwnerScope{{AccountID: effectTestAccount, ProjectID: "project-a", TargetIDs: []string{"slot-a"}}}}},
		"retirementReaders": []effectreadback.WorkloadPlanPeer{{PeerURI: effectTestRetireURI,
			Scopes: []effectreadback.WorkloadOwnerScope{{AccountID: effectTestAccount, ProjectID: "project-a", TargetIDs: []string{"slot-a"}}}}},
		"controller": effectController{ID: "controller-a", ControlPeerURI: effectTestControlURI,
			Connection: ReadOwner{Origin: "https://" + targetListener.Addr().String(), PeerURI: dependency.PeerURI, TLS: target}, PrivateAudience: "iori-private",
			BearerFile: writeFile(t, directory, "controller-token", []byte(qualificationBearer(t, "controller-a", effectTestAccount, "iori-private")), 0400)},
		"slot": slot,
		"kubernetes": effectKubernetes{Origin: kubernetes.URL, CAFile: caFile,
			TokenFile: writeFile(t, directory, "kubernetes-token", []byte("fixture-kubernetes-token\n"), 0400)},
		"render": effectRendering{CarrierImage: "registry.test/launcher@" + digest,
			RuntimeClassName: "protected", ReadOnlyRootFilesystem: true, RunAsUser: 1000, RunAsGroup: 1000},
		"planOwner": dependency, "registry": registryOwnerUpstream{Origin: kubernetes.URL, CAFile: caFile},
		"proofs": AssignmentProof{Audience: "installation-a", Keys: []ProofKey[FenceScope]{
			{Issuer: "owner-a", KeyID: "key-a", PublicKey: base64.RawURLEncoding.EncodeToString(public),
				Scopes: []FenceScope{{Kind: "workloads", TargetID: "slot-a", Mechanism: "fenced_at_owner"}}}}},
		"signer":   effectSigner{Issuer: "owner-a", KeyID: "key-a", SeedFile: writeFile(t, directory, "signer-seed", private.Seed(), 0400)},
		"database": database,
		"wal":      map[string]any{"owner": dependency, "timeout": "2s"},
	}
	profile := func(name string) string {
		t.Helper()
		raw, err := json.Marshal(config)
		if err != nil {
			t.Fatal(err)
		}
		return writeFile(t, directory, name, raw, 0600)
	}
	if _, _, cleanup, err := OpenWorkloadEffectOwner(t.Context(), profile("missing-retirement-token.json")); err == nil ||
		!strings.Contains(err.Error(), "read-only Kubernetes credential") || cleanup != nil {
		if cleanup != nil {
			cleanup()
		}
		t.Fatalf("retirement reader without a distinct Kubernetes token: %v", err)
	}
	kube := config["kubernetes"].(effectKubernetes)
	kube.RetirementReadTokenFile = writeFile(t, directory, "retirement-token", []byte("fixture-inventory-token\n"), 0400)
	config["kubernetes"] = kube
	if _, _, cleanup, err := OpenWorkloadEffectOwner(t.Context(), profile("missing-runtime-owner.json")); err == nil ||
		!strings.Contains(err.Error(), "independent runtime owner") || cleanup != nil {
		if cleanup != nil {
			cleanup()
		}
		t.Fatalf("retirement reader without a separate runtime owner: %v", err)
	}
	config["retirementRuntimeOwner"] = ReadOwner{Origin: runtime.URL, PeerURI: runtimeURI, TLS: reader}
	if _, _, cleanup, err := OpenWorkloadEffectOwner(t.Context(), profile("reused-runtime-client.json")); err == nil ||
		!strings.Contains(err.Error(), "separate identity") || cleanup != nil {
		if cleanup != nil {
			cleanup()
		}
		t.Fatalf("runtime owner with reused client certificate: %v", err)
	}
	config["retirementRuntimeOwner"] = ReadOwner{Origin: runtime.URL, PeerURI: runtimeURI, TLS: runtimeClient}
	readServer, controlServer, release, err := OpenWorkloadEffectOwner(t.Context(), profile("effect-owner.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(release)
	if kubeCalls.Load() != 0 || targetAPI.exactReads.Load() != 0 {
		t.Fatalf("startup made %d Kubernetes reads and %d target reads", kubeCalls.Load(), targetAPI.exactReads.Load())
	}
	effectTestServe(t, readServer, readerListener)
	effectTestServe(t, controlServer, controllerListener)

	const readPath = "/v1/readback"
	const controlPath = "/v1/control"
	readBody := fmt.Sprintf(`{"version":1,"requestId":"operation","scope":{"installationId":"installed","address":{"accountId":%q,"projectId":"project-a","applicationId":%q,"environmentId":%q},"assignmentGeneration":"1","specRevision":"0","protectedTargetsDigest":%q},"items":[{"itemId":"fence","target":{"kind":"workloads","targetId":"slot-a"},"kind":"fence","selector":{}}]}`,
		effectTestAccount, effectTestApplication, effectTestEnvironment, digest)
	retirementBody := strings.NewReplacer(`"specRevision":"0"`, `"specRevision":"2"`, `"kind":"fence","selector":{}`,
		`"kind":"retired_workload","selector":{"componentId":"worker","componentKind":"worker","removedAtRevision":"2","placementSnapshotId":"placement-1"}`).Replace(readBody)
	for _, probe := range []struct {
		name, address, path, body, match string
		client                           MTLS
		status                           int
	}{
		{"reader accepts its own reader identity", readServer.Addr, readPath, readBody, `"result":"unavailable"`, reader, 200},
		{"retirement accepts its own reader identity", readServer.Addr, readPath, retirementBody, `"result":"unavailable"`, retirement, 200},
		{"fence reader has no retirement scope", readServer.Addr, readPath, retirementBody, "", reader, 403},
		{"retirement reader has no fence scope", readServer.Addr, readPath, readBody, "", retirement, 403},
		{"retirement reader cannot manage effect", controlServer.Addr, controlPath, "{}", "", retirement, 403},
		{"reader refuses the controller identity", readServer.Addr, readPath, readBody, "", controller, 403},
		{"reader has no management route", readServer.Addr, controlPath, "{}", "", reader, 404},
		{"management accepts its own controller identity", controlServer.Addr, controlPath, "{}", "invalid workload effect request", controller, 400},
		{"management refuses the readback identity", controlServer.Addr, controlPath, "{}", "", reader, 403},
		{"management has no readback route", controlServer.Addr, readPath, readBody, "", controller, 404},
		{"reader handshake requires a certificate", readServer.Addr, readPath, readBody, "", MTLS{}, 0},
		{"management handshake requires a certificate", controlServer.Addr, controlPath, "{}", "", MTLS{}, 0},
	} {
		t.Run(probe.name, func(t *testing.T) {
			config := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
			if probe.client.CertificateFile != "" {
				authenticated, err := probe.client.Load()
				if err != nil {
					t.Fatal(err)
				}
				config = authenticated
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
				t.Fatalf("status %d, body %q, error %v", response.StatusCode, body, err)
			}
		})
	}

	t.Run("authorized slot read checks Kubernetes and current assignment", func(t *testing.T) {
		scope := ownercontrol.Scope{InstallationID: "installed", ControllerID: "controller-a", Target: protectedTarget,
			Address: fenceproof.Address{AccountID: effectTestAccount, ProjectID: "project-a",
				ApplicationID: effectTestApplication, EnvironmentID: effectTestEnvironment}}
		clientTLS, err := controller.Load()
		if err != nil {
			t.Fatal(err)
		}
		transport := &http.Transport{TLSClientConfig: clientTLS}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
		readSlot := func(scope ownercontrol.Scope, wantStatus int, match string) {
			t.Helper()
			body, err := ownercontrol.Wrap(scope, map[string]any{"version": 1, "action": "read-slot", "componentId": "worker",
				"pair": map[string]string{"assignmentGeneration": "1", "specRevision": "1", "protectedTargetsDigest": protectedDigest}})
			if err != nil {
				t.Fatal(err)
			}
			response, err := client.Post("https://"+controlServer.Addr+ownercontrol.Path, "application/json", strings.NewReader(string(body)))
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			raw, err := io.ReadAll(response.Body)
			if err != nil || response.StatusCode != wantStatus || !strings.Contains(string(raw), match) {
				t.Fatalf("status %d, body %q, error %v", response.StatusCode, raw, err)
			}
		}

		otherAccount := scope
		otherAccount.Address.AccountID = "account-b"
		readSlot(otherAccount, http.StatusForbidden, "forbidden")
		if targetAPI.exactReads.Load() != 0 || kubeCalls.Load() != 0 {
			t.Fatal("foreign account reached the target or Kubernetes")
		}

		readSlot(scope, http.StatusServiceUnavailable, "workload effect unavailable")
		if targetAPI.exactReads.Load() != 1 || deploymentCalls.Load() != 0 {
			t.Fatal("Kubernetes outage did not stop slot observation")
		}

		kubeAvailable.Store(true)
		readSlot(scope, http.StatusOK, `"uid":"deployment-a"`)
		if targetAPI.exactReads.Load() != 3 || deploymentCalls.Load() != 1 {
			t.Fatal("slot observation did not check the assignment on both sides of the Deployment read")
		}

		replacedServiceAccount.Store(true)
		readSlot(scope, http.StatusServiceUnavailable, "workload effect unavailable")
		if targetAPI.exactReads.Load() != 4 || deploymentCalls.Load() != 1 {
			t.Fatal("replaced ServiceAccount did not stop the Deployment read")
		}
	})
}

func effectTestDatabase(t *testing.T, directory, dbname, login, runtimeRole string, migrations ...string) Database {
	t.Helper()
	// The standard DL01 fixture is socket-only. The owner runtime also needs
	// a loopback TLS listener for its verify-full PostgreSQL connection.
	socket, caFile, port := os.Getenv("IORI_DL01_SOCKET"), os.Getenv("IORI_EFFECT_OWNER_PG_CA"), os.Getenv("IORI_EFFECT_OWNER_PG_PORT")
	if socket == "" || caFile == "" || port == "" {
		t.Skip("requires the isolated PostgreSQL 18 DL01 fixture with loopback TLS")
	}
	adminDSN := fmt.Sprintf("host=%s port=%s user=iori_dl01_admin sslmode=disable", socket, port)
	admin, err := pgx.Connect(t.Context(), adminDSN+" dbname=postgres")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close(context.Background()) })
	var isolated bool
	if err := admin.QueryRow(t.Context(), `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND current_setting('listen_addresses') = '127.0.0.1' AND current_setting('ssl') = 'on'
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture with local TLS required: %v", err)
	}
	for _, entry := range []struct{ create, drop string }{
		{`CREATE ROLE ` + runtimeRole + ` NOLOGIN`, `DROP ROLE ` + runtimeRole},
		{`CREATE ROLE ` + login + ` LOGIN IN ROLE ` + runtimeRole, `DROP ROLE ` + login},
		{`CREATE DATABASE ` + dbname, `DROP DATABASE ` + dbname},
	} {
		if _, err := admin.Exec(t.Context(), entry.create); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := admin.Exec(context.Background(), entry.drop); err != nil {
				t.Error(err)
			}
		})
	}
	setup, err := pgx.Connect(t.Context(), adminDSN+" dbname="+dbname)
	if err != nil {
		t.Fatal(err)
	}
	defer setup.Close(t.Context())
	for _, name := range migrations {
		migration, err := os.ReadFile("../../deploy/postgresql/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := setup.Exec(t.Context(), string(migration), pgx.QueryExecModeSimpleProtocol); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := setup.Exec(t.Context(), `GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO `+runtimeRole); err != nil {
		t.Fatal(err)
	}
	tlsDir := filepath.Dir(caFile)
	dsn := url.URL{Scheme: "postgres", User: url.User(login), Host: net.JoinHostPort("127.0.0.1", port), Path: "/" + dbname,
		RawQuery: url.Values{
			"sslmode": {"verify-full"}, "sslrootcert": {caFile},
			"sslcert": {filepath.Join(tlsDir, login+".crt")}, "sslkey": {filepath.Join(tlsDir, login+".key")},
		}.Encode(),
	}
	database := Database{DSNFile: writeFile(t, directory, "postgres-dsn", []byte(dsn.String()), 0400), CAFile: caFile}
	config, err := database.Load()
	if err != nil {
		t.Fatal(err)
	}
	client, err := pgx.ConnectConfig(t.Context(), config.ConnConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close(t.Context())
	var certificateLogin bool
	if err := client.QueryRow(t.Context(), `SELECT session_user = $1 AND current_database() = $2 AND ssl AND COALESCE(client_dn, '') <> ''
		FROM pg_catalog.pg_stat_ssl WHERE pid = pg_catalog.pg_backend_pid()`, login, dbname).Scan(&certificateLogin); err != nil || !certificateLogin {
		t.Fatalf("fixture PostgreSQL connection requires the exact database and a certificate login: %v", err)
	}
	return database
}

func effectTestCertificate(t *testing.T, directory, caFile, caKey, name, rawURI string, usage x509.ExtKeyUsage, serial int64, dnsNames ...string) MTLS {
	t.Helper()
	return testServiceIdentity(t, directory, caFile, caKey, name, rawURI, usage, serial, []net.IP{net.ParseIP("127.0.0.1")}, dnsNames...)
}

func testServiceIdentity(t *testing.T, directory, caFile, caKey, name, rawURI string, usage x509.ExtKeyUsage, serial int64, ips []net.IP, dnsNames ...string) MTLS {
	t.Helper()
	ca, err := tls.LoadX509KeyPair(caFile, caKey)
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uri, err := url.Parse(rawURI)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		URIs: []*url.URL{uri}, DNSNames: dnsNames, IPAddresses: ips}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.Leaf, public, ca.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return MTLS{CAFile: caFile,
		CertificateFile: writeFile(t, directory, name+".crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644),
		KeyFile:         writeFile(t, directory, name+".key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600)}
}

func effectTestListener(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return listener
}

func effectTestServe(t *testing.T, server *http.Server, listener net.Listener) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- server.ServeTLS(listener, "", "") }()
	t.Cleanup(func() {
		if err := server.Close(); err != nil {
			t.Error(err)
		}
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Error(err)
		}
	})
}

func effectTestKubernetes(t *testing.T, w http.ResponseWriter, r *http.Request, serviceAccountUID string) {
	t.Helper()
	if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer fixture-kubernetes-token" || r.URL.RawQuery != "" {
		t.Errorf("unexpected Kubernetes access: %s %s", r.Method, r.URL.Path)
		http.Error(w, "invalid Kubernetes access", 400)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/api/v1/namespaces/" + effectTestAccount:
		fmt.Fprintf(w, `{"kind":"Namespace","apiVersion":"v1","metadata":{"name":%q,"uid":"namespace-a","resourceVersion":"17"}}`, effectTestAccount)
	case "/api/v1/namespaces/" + effectTestAccount + "/serviceaccounts/" + effectTestApplication:
		fmt.Fprintf(w, `{"kind":"ServiceAccount","apiVersion":"v1","metadata":{"name":%q,"namespace":%q,"uid":%q,"resourceVersion":"29"}}`,
			effectTestApplication, effectTestAccount, serviceAccountUID)
	case "/apis/apps/v1/namespaces/" + effectTestAccount + "/deployments/worker":
		fmt.Fprintf(w, `{"kind":"Deployment","apiVersion":"apps/v1","metadata":{"name":"worker","namespace":%q,"uid":"deployment-a","resourceVersion":"31","labels":{"app":"worker"},"annotations":{"iori.pro-robotech.io/workload-gate":"bootstrap","iori.pro-robotech.io/workload-command":"none"}},"spec":{"replicas":0,"selector":{"matchLabels":{"app":"worker"}},"template":{"metadata":{"labels":{"app":"worker"}},"spec":{"containers":[{"name":"dormant","image":"registry.test/dormant:fixture"}]}}}}`, effectTestAccount)
	default:
		t.Errorf("unexpected Kubernetes object: %s", r.URL.Path)
		http.NotFound(w, r)
	}
}

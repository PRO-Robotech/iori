//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

func TestAssignmentDatabaseAuditRequiresRuntimeFactory(t *testing.T) {
	cfg := installationWorkloadConfigFixture(t)
	cfg.AccountTemplate.InstallationWorkload.DatabaseOrderRegistry = &assignmentDatabaseOrderRegistry{
		InfraNamespaceUID: "00000000-0000-4000-8000-000000000019", RequiredPlatforms: []string{"linux/amd64"},
	}
	cfg.DatabaseOrderAudit = &assignmentDatabaseOrderAudit{}
	runtime, err := OpenAssignmentController(t.Context(), writeInstallationWorkloadConfig(t, cfg), false)
	if runtime != nil {
		runtime.Close()
	}
	if runtime != nil || err == nil || !strings.Contains(err.Error(), "requires the installed native database order factory") {
		t.Fatalf("audit was accepted without a native runtime factory: %v", err)
	}
}

func TestAssignmentDatabaseAuditReadsOnlyChallengeBoundSignedPrefix(t *testing.T) {
	const (
		clientURI = "spiffe://audit.example/iori-controller-reader"
		serverURI = "spiffe://audit.example/cnpg-audit-cut"
		serverUID = "00000000-0000-4000-8000-000000000019"
		webhook   = "create.iori.example"
	)
	fixture := newAssignmentDatabaseOwnerFixture(t)
	cnpg := &fixture.session.Runtime.Owner.CNPG
	cnpg.Writer.ServerSPKISHA256 = sha256.Sum256([]byte("direct API serving key"))
	cnpg.Observer.Namespace, cnpg.Observer.WebhookName = cnpg.Writer.Namespace, webhook
	server := dbordereffect.CNPGWriterGuardAPIServer{
		Origin: cnpg.Writer.Origin, SPKISHA256: cnpg.Writer.ServerSPKISHA256, UID: serverUID,
	}
	query := dbordereffect.CNPGCreateAuditQuery{
		Target:      dbordereffect.CreateTarget{NamespaceTarget: cnpg.Writer.Namespace, Kind: "Cluster", Resource: "clusters", Name: "database"},
		WebhookName: webhook, AdmissionUID: "00000000-0000-4000-8000-000000000015", CNPGAttemptID: "00000000-0000-4000-8000-000000000017",
	}
	prefix, event := assignmentDatabaseAuditEvents(query, time.Now().UTC().Add(-time.Second))
	dir := protectedFixtureDir(t)
	path := writeFile(t, dir, "native-audit.jsonl", append(bytes.Clone(prefix), []byte(`{"kind":"Event"`)...), 0600)
	guardKey, _ := databaseOrderGuardKey(t)
	fixture.session.Runtime.GuardConfigFile = writeFile(t, dir, "guard.json", []byte(fmt.Sprintf(`{
		"version":1,"apiServerUid":%q,"validatingWebhookConfiguration":"iori-cnpg-create","timeout":"2s",
		"endpoint":{"url":"https://admission.example/validate-cnpg-create","caBundleSha256":"%x"},
		"vwcReadTokenFile":%q,"leaseFile":%q,"leasePublicKey":%q
	}`, serverUID, sha256.Sum256([]byte("webhook CA")), filepath.Join(dir, "vwc-token"), filepath.Join(dir, "lease.json"),
		base64.RawURLEncoding.EncodeToString(guardKey))), 0600)
	public, private := databaseOrderGuardKey(t)
	_, foreignKey := databaseOrderGuardKey(t)
	ca, caKey := writeTLSFiles(t, dir)
	serverTLS := effectTestCertificate(t, dir, ca, caKey, "cut-server", serverURI, x509.ExtKeyUsageServerAuth, 119)
	clientTLS := effectTestCertificate(t, dir, ca, caKey, "cut-client", clientURI, x509.ExtKeyUsageClientAuth, 120)
	serving, err := tls.LoadX509KeyPair(serverTLS.CertificateFile, serverTLS.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	roots, err := LoadRoots(ca)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var wanted string
	var baseline assignmentDatabaseAuditResponse
	seen := make(map[string]bool)
	endpoint := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		var request assignmentDatabaseAuditRequest
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || !ownerhttp.MatchesPeerURI(r.TLS.PeerCertificates[0], clientURI) ||
			r.Method != http.MethodPost || r.URL.RequestURI() != assignmentDatabaseAuditPath || r.Header.Get("Authorization") != "" ||
			json.NewDecoder(r.Body).Decode(&request) != nil || request.Version != 1 || request.Query.APIServer != server ||
			request.Query.Create != query || !jwsv1.ValidJTI(request.Query.Challenge) || seen[request.Query.Challenge] {
			t.Error("the audit authority did not receive a fresh, exactly pinned request over mTLS")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		seen[request.Query.Challenge] = true
		now := time.Now().UTC()
		cut := dbordereffect.CNPGNativeAuditCut{Query: request.Query, CoveredFrom: now.Add(-time.Minute), CoveredThrough: now,
			ObservedAt: now, PrefixBytes: len(prefix), PrefixSHA256: sha256.Sum256(prefix)}
		if wanted == "different prefix" {
			cut.PrefixSHA256[0] ^= 1
		}
		body, err := dbordereffect.CNPGNativeAuditCutProofBody(cut)
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		signer := private
		if wanted == "foreign signer" {
			signer = foreignKey
		}
		response := assignmentDatabaseAuditResponse{Version: 1, Cut: cut, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(signer, body))}
		switch wanted {
		case "":
			baseline = response
		case "replayed cut":
			response = baseline
		case "unsigned cut":
			response.Signature = ""
		}
		wire, err := json.Marshal(response)
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(wire)
	}))
	endpoint.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serving}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	endpoint.StartTLS()
	defer endpoint.Close()
	profile := assignmentDatabaseOrderAudit{Owner: ReadOwner{Origin: endpoint.URL, PeerURI: serverURI, TLS: clientTLS}, AuditFile: path,
		CutPublicKey: base64.RawURLEncoding.EncodeToString(public)}
	claims := &controllerEndpointClaims{origins: map[string]bool{server.Origin: true}, identities: make(map[string]bool)}
	reader, err := profile.open(2*time.Second, claims)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := profile.open(2*time.Second, claims); err == nil {
		t.Fatal("an already enrolled origin and identity was reused")
	}
	fixture.workload.databaseOrderAudit = reader
	lifetime, withdraw := context.WithCancel(t.Context())
	defer withdraw()
	runtime, err := fixture.workload.databaseOrderOwnerRuntime(lifetime, fixture.cfg, fixture.scope, fixture.session)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GuardConfigFile != "" || runtime.Owner.CNPG.Guard.APIServer() != server || fixture.session.Runtime.Owner.CNPG.Observer.ReadAudit != nil {
		t.Fatal("assignment did not share the loaded guard pin or mutated the factory configuration")
	}
	audit := runtime.Owner.CNPG.Observer.ReadAudit
	batch, err := audit(t.Context(), query)
	if err != nil || batch.Namespace != query.Target.NamespaceTarget || len(batch.Events) != 1 || !bytes.Equal(batch.Events[0], event) {
		t.Fatalf("the bound audit reader did not return the exact signed event: %v", err)
	}
	for _, tc := range []struct {
		name string
		want error
	}{
		{"replayed cut", dborderowner.ErrUnavailable},
		{"unsigned cut", dborderowner.ErrUnavailable},
		{"foreign signer", dborderowner.ErrDenied},
		{"different prefix", dborderowner.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mu.Lock()
			wanted = tc.name
			mu.Unlock()
			if batch, err := audit(t.Context(), query); !errors.Is(err, tc.want) || len(batch.Events) != 0 {
				t.Fatalf("unconfirmed audit returned evidence: %v", err)
			}
		})
	}
	foreign := query
	foreign.Target.Scope.Address.EnvironmentID = "ien-00000000000000002"
	if batch, err := audit(t.Context(), foreign); !errors.Is(err, dborderowner.ErrDenied) || len(batch.Events) != 0 {
		t.Fatalf("another Environment reached the scoped audit source: %v", err)
	}
	withdraw()
	if batch, err := audit(t.Context(), query); !errors.Is(err, dborderowner.ErrUnavailable) || len(batch.Events) != 0 {
		t.Fatalf("the withdrawn session retained audit access: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 5 {
		t.Fatalf("received %d audit challenges, want five", len(seen))
	}
}

func assignmentDatabaseAuditEvents(q dbordereffect.CNPGCreateAuditQuery, start time.Time) (prefix, complete []byte) {
	start = start.Truncate(time.Microsecond)
	uri := "/apis/postgresql.cnpg.io/v1/namespaces/" + q.Target.Namespace + "/clusters?fieldManager=iori-db-create-v1-" + q.CNPGAttemptID + "&fieldValidation=Strict"
	const common = `"apiVersion":"audit.k8s.io/v1","kind":"Event","level":"RequestResponse","verb":"create",` +
		`"auditID":"00000000-0000-4000-8000-000000000021","user":{"username":"system:serviceaccount:prt-iori:iori-controller"},` +
		`"objectRef":{"apiGroup":"postgresql.cnpg.io","apiVersion":"v1","resource":"clusters","namespace":%q},` +
		`"requestURI":%q,"requestReceivedTimestamp":%q,`
	header := fmt.Sprintf(common, q.Target.Namespace, uri, start.Format(time.RFC3339Nano))
	received := "{" + header + fmt.Sprintf(`"stage":"RequestReceived","stageTimestamp":%q}`, start.Format(time.RFC3339Nano))
	complete = []byte("{" + header + fmt.Sprintf(`"stage":"ResponseComplete","stageTimestamp":%q,"responseStatus":{"code":403}}`,
		start.Add(time.Millisecond).Format(time.RFC3339Nano)))
	return []byte(received + "\n" + string(complete) + "\n"), complete
}

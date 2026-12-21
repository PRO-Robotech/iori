// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apigrpc"
	"github.com/PRO-Robotech/iori/internal/apiserver"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/kanameregistry"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestEmptyControllerCatalogRejectsPrivateConfiguration(t *testing.T) {
	cfg := Config{
		Database: &pgxpool.Config{}, EmptyControllerCatalog: true,
		PublicKaname:  access.KanameConfig{Issuer: runtimeIssuer, Audience: runtimePublic},
		PrivateKaname: access.KanameConfig{Issuer: runtimeIssuer, Audience: runtimePrivate},
	}
	for _, test := range []struct {
		name   string
		change func(*Config)
	}{
		{"profiles", func(c *Config) { c.Controllers = runtimeProfiles{} }},
		{"even typed nil profiles", func(c *Config) { c.Controllers = (*runtimeProfiles)(nil) }},
		{"approved mappings", func(c *Config) { c.PrivateKaname.ServiceAccountClients = map[string]string{"client": "subject"} }},
		{"credentials", func(c *Config) { c.PrivateKaname.TLSConfig = &tls.Config{} }},
		{"scoped observation", func(c *Config) { c.ScopedObservationSlots = []apigrpc.ScopedObservationSlot{{}} }},
		{"scoped guard", func(c *Config) { c.ScopedObservationGuards = []apiserver.ScopedObservationGuard{{}} }},
		{"assignment proof", func(c *Config) { c.AssignmentProof = &fenceproof.Verifier{} }},
		{"trusted build transition", func(c *Config) { c.TrustedBuildTransition = &TrustedBuildTransitionConfig{} }},
		{"projection metadata", func(c *Config) { c.ProjectionMetadataSlots = []apiserver.ProjectionMetadataSlot{{}} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			invalid := cfg
			test.change(&invalid)
			if err := validate(invalid, Authorities{}); err == nil || !strings.Contains(err.Error(), "empty controller catalog") {
				t.Fatalf("startup validation = %v, want empty controller catalog conflict", err)
			}
		})
	}
	for _, authorities := range []Authorities{{Assignments: runtimeOwners{}}, {StatusEvidence: runtimeOwners{}}} {
		if err := validate(cfg, authorities); err == nil || !strings.Contains(err.Error(), "empty controller catalog") {
			t.Fatalf("startup with an installed controller authority = %v", err)
		}
	}
}

func TestEmptyControllerCatalogRuntime(t *testing.T) {
	_, database := runtimeDatabase(t)
	ctx := t.Context()
	serverCert := newRuntimeCert(t, x509.ExtKeyUsageServerAuth, "")
	clientCert := newRuntimeCert(t, x509.ExtKeyUsageClientAuth, runtimeController)
	serverRoots, clientRoots := runtimeRoots(serverCert), runtimeRoots(clientCert)
	peerTLS := &tls.Config{RootCAs: serverRoots, Certificates: []tls.Certificate{clientCert}, MinVersion: tls.VersionTLS12}
	serveTLS := &tls.Config{Certificates: []tls.Certificate{serverCert}, ClientCAs: clientRoots,
		ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12}
	publicToken := runtimeToken(t, runtimePublic)
	privateToken := runtimeToken(t, runtimePrivate)
	dualToken := runtimeToken(t, []string{runtimePublic, runtimePrivate})
	var introspections, checks atomic.Int64
	var allowRevisionStatus atomic.Bool
	introspection := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		introspections.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != "/internal/tokens/introspect" || r.ParseForm() != nil {
			http.NotFound(w, r)
			return
		}
		token := r.PostForm.Get("token")
		_ = json.NewEncoder(w).Encode(map[string]bool{"active": token == publicToken || token == privateToken || token == dualToken})
	}))
	introspection.TLS = serveTLS.Clone()
	introspection.StartTLS()
	t.Cleanup(introspection.Close)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	iam := grpc.NewServer(grpc.Creds(credentials.NewTLS(serveTLS)))
	iamv1.RegisterInternalIAMServiceServer(iam, catalogRuntimeIAM{checks: &checks, allowRevisionStatus: &allowRevisionStatus})
	go func() { _ = iam.Serve(listener) }()
	t.Cleanup(iam.Stop)

	preconditions, cursors, vaultKeys, policy, _ := runtimeKeys(t)
	var revoked atomic.Bool
	references := newRuntimeReferences(t, &revoked)
	vault := newRuntimeVault(t, database, policy, references.owners.InstallationID, publicToken, &revoked)
	reservation, err := vault.repository.GetRegistration(ctx, store.ConfirmEnvironmentRPC, runtimeEnv)
	if err != nil {
		t.Fatal(err)
	}
	registration := &runtimeRegistrationReader{
		model:         kanameregistry.ModelPin{Revision: policy.ModelRevision, Digest: policy.ModelDigest},
		environment:   reservation.CreatedAt.UTC().Truncate(time.Second).Format(time.RFC3339),
		configVersion: vault.item.SourceVersion,
	}
	ports := runtimePorts(t)
	cfg := Config{
		Database: database, EmptyControllerCatalog: true,
		PublicKaname: access.KanameConfig{
			Issuer: runtimeIssuer, Audience: runtimePublic, IAMAddress: listener.Addr().String(),
			IntrospectionURL: introspection.URL + "/internal/tokens/introspect", TLSConfig: peerTLS,
			ServiceAccountClients: map[string]string{"runtime-key": "runtime-caller"}, Timeout: time.Second,
		},
		PrivateKaname: access.KanameConfig{Issuer: runtimeIssuer, Audience: runtimePrivate},
		Preconditions: preconditions, Cursors: cursors, VaultKeys: vaultKeys, Registration: policy,
		ReferenceOwners: references.owners, Vault: vault.config,
		Listeners: apiserver.Config{
			PublicAddress: ports[0], PrivateAddress: ports[1], OpsAddress: ports[2], ControllerRoots: clientRoots,
			PublicCertificate: serverCert, PrivateCertificate: serverCert, ShutdownTimeout: 2 * time.Second,
		},
	}
	owners, wal := runtimeOwners{}, &runtimePoolWAL{}
	runtime, err := New(ctx, cfg, Authorities{
		WAL: wal, KanameRegistration: registration, Manifests: owners,
		Vault: VaultAuthorities{Roles: vault.roleOwner, Exchange: vault},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	if runtime.private.kaname != nil {
		t.Fatal("empty catalog constructed a private Kaname client")
	}
	run, stop := context.WithCancel(ctx)
	opened, confirmed, observed := wal.opened.Load(), wal.confirmed.Load(), wal.observed.Load()
	done := make(chan error, 1)
	go func() { done <- runtime.Run(run) }()
	defer func() {
		stop()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("shutdown: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Error("API did not shut down")
		}
	}()
	waitRuntime(t, done, ports[2])
	if wal.observed.Load() <= observed || wal.opened.Load() != opened || wal.confirmed.Load() != confirmed {
		t.Fatal("readiness must read the WAL publication without opening or confirming a transaction")
	}

	peer, err := grpc.NewClient(ports[1], grpc.WithTransportCredentials(credentials.NewTLS(peerTLS)))
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	controller := ioriv1.NewInternalControllerServiceClient(peer)
	operations := operation.NewOperationServiceClient(peer)
	beforeAuth, beforeCheck := introspections.Load(), checks.Load()
	for _, token := range []string{privateToken, publicToken, dualToken} {
		call, cancel := context.WithTimeout(ctx, 2*time.Second)
		call = metadata.AppendToOutgoingContext(call, "authorization", "Bearer "+token)
		_, controllerErr := controller.ListTargets(call, &ioriv1.ListTargetsRequest{ProjectId: runtimeProject})
		_, operationErr := operations.Get(call, &operation.GetOperationRequest{OperationId: "unknown"})
		cancel()
		if status.Code(controllerErr) != codes.Unauthenticated || status.Code(operationErr) != codes.Unauthenticated {
			t.Fatalf("private controller and operation status = %s, %s, want Unauthenticated",
				status.Code(controllerErr), status.Code(operationErr))
		}
	}
	if introspections.Load() != beforeAuth || checks.Load() != beforeCheck {
		t.Fatal("private admission consulted upstream Kaname")
	}

	public := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: serverRoots}}, Timeout: 2 * time.Second}
	defer public.CloseIdleConnections()
	path := "https://" + ports[0] + "/iori/v1/environments/" + runtimeEnv
	opened, confirmed = wal.opened.Load(), wal.confirmed.Load()
	code, _ := runtimeRefRequest(t, public, http.MethodGet, path, publicToken, "", "")
	if code != http.StatusOK || introspections.Load() <= beforeAuth || checks.Load() <= beforeCheck {
		t.Fatalf("public registered Environment HTTP %d, want authenticated HTTP 200", code)
	}
	if wal.opened.Load() <= opened || wal.confirmed.Load() <= confirmed {
		t.Fatal("public Environment read did not open and confirm its WAL boundary")
	}
	wal.refuseConfirmation.Store(true)
	code, _ = runtimeRefRequest(t, public, http.MethodGet, path, publicToken, "", "")
	wal.refuseConfirmation.Store(false)
	if code != http.StatusServiceUnavailable {
		t.Fatalf("public Environment read with refused WAL confirmation HTTP %d, want 503", code)
	}
	code, _ = runtimeRefRequest(t, public, http.MethodGet, path+"/status", publicToken, "", "")
	if code != http.StatusForbidden {
		t.Fatalf("public revision status without its own grant HTTP %d, want 403", code)
	}
	allowRevisionStatus.Store(true)
	code, body := runtimeRefRequest(t, public, http.MethodGet, path+"/status", publicToken, "", "")
	if code != http.StatusOK {
		t.Fatalf("public revision status HTTP %d, want 200", code)
	}
	var statusView struct {
		State  string `json:"state"`
		Result string `json:"result"`
	}
	if err := json.Unmarshal(body, &statusView); err != nil || statusView.Result != "wait" ||
		(statusView.State != "spec_absent" && statusView.State != "unassigned") {
		t.Fatalf("unexpected status without controllers: %+v, %v", statusView, err)
	}
	code, _ = runtimeRefRequest(t, public, http.MethodPost, path+":assignController", publicToken,
		"closed-controller", `{"controllerSubjectId":"runtime-caller"}`)
	if code != http.StatusNotFound {
		t.Fatalf("assignment during bootstrapping HTTP %d, want 404", code)
	}
	for _, token := range []string{privateToken, dualToken} {
		code, _ = runtimeRefRequest(t, public, http.MethodGet, path, token, "", "")
		if code != http.StatusUnauthorized {
			t.Fatalf("public accepted a controller audience, HTTP %d", code)
		}
	}
}

type catalogRuntimeIAM struct {
	runtimeIAM
	checks              *atomic.Int64
	allowRevisionStatus *atomic.Bool
}

func (a catalogRuntimeIAM) Check(ctx context.Context, req *iamv1.CheckRequest) (*iamv1.CheckResponse, error) {
	a.checks.Add(1)
	if req.GetRelation() == "v_readrevisionstatus" && req.GetObject() == "iori_environment:"+runtimeEnv &&
		req.GetSubjectId() == "service_account:runtime-caller" && req.GetConsistency() == iamv1.CheckRequest_HIGHER_CONSISTENCY {
		return &iamv1.CheckResponse{Allowed: a.allowRevisionStatus.Load()}, nil
	}
	return a.runtimeIAM.Check(ctx, req)
}

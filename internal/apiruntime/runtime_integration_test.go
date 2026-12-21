// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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
	"github.com/PRO-Robotech/iori/internal/regproof"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	runtimeAccount    = "runtime-account"
	runtimeProject    = "runtime-project"
	runtimeApp        = "iap-00000000000000001"
	runtimeEnv        = "ien-00000000000000001"
	runtimeIssuer     = "https://issuer.runtime.test"
	runtimePublic     = "iori-runtime-public"
	runtimePrivate    = "iori-runtime-private"
	runtimeController = "spiffe://runtime.test/controller"
)

func TestAPIRuntime(t *testing.T) {
	ctx := t.Context()
	admin, database := runtimeDatabase(t)
	serverCert := newRuntimeCert(t, x509.ExtKeyUsageServerAuth, "")
	clientCert := newRuntimeCert(t, x509.ExtKeyUsageClientAuth, runtimeController)
	serverRoots, clientRoots := runtimeRoots(serverCert), runtimeRoots(clientCert)
	peerTLS := &tls.Config{RootCAs: serverRoots, Certificates: []tls.Certificate{clientCert}, MinVersion: tls.VersionTLS12}
	serveTLS := &tls.Config{Certificates: []tls.Certificate{serverCert}, ClientCAs: clientRoots,
		ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12}

	publicToken := runtimeToken(t, runtimePublic)
	privateToken := runtimeToken(t, runtimePrivate)
	dualToken := runtimeToken(t, []string{runtimePublic, runtimePrivate})
	var publicRevoked, kanameOffline, walOffline, ociOffline atomic.Bool
	introspection := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/internal/tokens/introspect" || r.ParseForm() != nil {
			http.NotFound(w, r)
			return
		}
		if kanameOffline.Load() {
			http.Error(w, "synthetic-kaname-outage", http.StatusServiceUnavailable)
			return
		}
		token := r.PostForm.Get("token")
		_ = json.NewEncoder(w).Encode(map[string]bool{"active": (token == publicToken && !publicRevoked.Load()) || token == privateToken || token == dualToken})
	}))
	introspection.TLS = serveTLS.Clone()
	introspection.StartTLS()
	t.Cleanup(introspection.Close)
	iamListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	iam := grpc.NewServer(grpc.Creds(credentials.NewTLS(serveTLS)))
	iamv1.RegisterInternalIAMServiceServer(iam, runtimeIAM{})
	go func() { _ = iam.Serve(iamListener) }()
	t.Cleanup(iam.Stop)

	base := access.KanameConfig{Issuer: runtimeIssuer, Audience: runtimePublic, IAMAddress: iamListener.Addr().String(),
		IntrospectionURL: introspection.URL + "/internal/tokens/introspect", TLSConfig: peerTLS,
		ServiceAccountClients: map[string]string{"runtime-key": "runtime-caller"}, Timeout: time.Second}
	private := base
	private.Audience = runtimePrivate
	ports := runtimePorts(t)
	preconditions, cursors, vaultKeys, policy, fence := runtimeKeys(t)
	references := newRuntimeReferences(t, &publicRevoked)
	references.publicOffline = &kanameOffline
	references.owners.Routes.Timeout = 3 * time.Second
	vault := newRuntimeVault(t, database, policy, references.owners.InstallationID, publicToken, &publicRevoked)
	cfg := Config{
		Database: database, PublicKaname: base, PrivateKaname: private, Controllers: runtimeProfiles{},
		Preconditions: preconditions, Cursors: cursors, VaultKeys: vaultKeys, Registration: policy, AssignmentProof: fence,
		ReferenceOwners: references.owners, Vault: vault.config,
		Listeners: apiserver.Config{
			PublicAddress: ports[0], PrivateAddress: ports[1], OpsAddress: ports[2], ControllerRoots: clientRoots,
			PublicCertificate: serverCert, PrivateCertificate: serverCert, ShutdownTimeout: 2 * time.Second,
		},
	}
	owners := runtimeOwners{ociOffline: &ociOffline}
	reservation, err := vault.repository.GetRegistration(ctx, store.ConfirmEnvironmentRPC, runtimeEnv)
	if err != nil {
		t.Fatal(err)
	}
	registration := runtimeRegistrationReader{
		model:         kanameregistry.ModelPin{Revision: policy.ModelRevision, Digest: policy.ModelDigest},
		environment:   reservation.CreatedAt.UTC().Truncate(time.Second).Format(time.RFC3339),
		configVersion: vault.item.SourceVersion,
	}
	catalog, err := pgxpool.NewWithConfig(ctx, admin)
	if err != nil {
		t.Fatal(err)
	}
	defer catalog.Close()
	dependencies := Authorities{
		WAL: runtimeWAL{offline: &walOffline, catalog: catalog}, KanameRegistration: &registration,
		Manifests: owners, Assignments: owners, StatusEvidence: owners,
		Vault: VaultAuthorities{Roles: vault.roleOwner, Exchange: vault},
	}

	wrongAudience := cfg
	wrongAudience.PrivateKaname.Audience = wrongAudience.PublicKaname.Audience
	if ignored, err := New(ctx, wrongAudience, dependencies); err == nil {
		_ = ignored.Close()
		t.Fatal("allowed a shared controller and public audience")
	}
	samePeer := cfg
	referenceCopy := *cfg.ReferenceOwners
	referenceCopy.Databases.PeerURI = referenceCopy.Routes.PeerURI
	samePeer.ReferenceOwners = &referenceCopy
	if ignored, err := New(ctx, samePeer, dependencies); err == nil {
		_ = ignored.Close()
		t.Fatal("allowed a shared route and database metadata owner identity")
	} else if !strings.Contains(err.Error(), "independent route and database") {
		t.Fatalf("unexpected shared owner refusal: %v", err)
	}
	elevated := cfg
	elevated.Database = admin
	denied, err := New(ctx, elevated, dependencies)
	if err != nil {
		t.Fatal(err)
	}
	if err := denied.pools.ordinary.Ping(ctx); !errors.Is(err, store.ErrWALAuthorityUnavailable) {
		denied.Close()
		t.Fatalf("migration login obtained a serving backend: %v", err)
	}
	denied.Close()
	missingOwner := dependencies
	missingOwner.StatusEvidence = nil
	if ignored, err := New(ctx, cfg, missingOwner); err == nil {
		_ = ignored.Close()
		t.Fatal("allowed startup without the effect owner reader")
	}
	missingExchange := dependencies
	missingExchange.Vault.Exchange = nil
	if ignored, err := New(ctx, cfg, missingExchange); err == nil {
		_ = ignored.Close()
		t.Fatal("allowed startup without the Vault grant exchanger")
	}

	t.Run("withholds_serving_access_on_incompatible_schema", func(t *testing.T) {
		pool, err := pgxpool.NewWithConfig(t.Context(), admin)
		if err != nil {
			t.Fatal(err)
		}
		defer pool.Close()
		var version int64
		var checksum []byte
		if err := pool.QueryRow(t.Context(),
			"SELECT version, checksum FROM iori.schema_migrations ORDER BY version DESC LIMIT 1",
		).Scan(&version, &checksum); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(t.Context(), "UPDATE iori.schema_migrations SET checksum = $2 WHERE version = $1",
			version, make([]byte, 32)); err != nil {
			t.Fatal(err)
		}
		defer func() {
			restore, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := pool.Exec(restore, "UPDATE iori.schema_migrations SET checksum = $2 WHERE version = $1",
				version, checksum); err != nil {
				t.Errorf("restore migration checksum: %v", err)
			}
		}()
		pending, err := New(t.Context(), cfg, dependencies)
		if err != nil {
			t.Fatal(err)
		}
		defer pending.Close()
		if err := pending.pools.ordinary.Ping(t.Context()); !errors.Is(err, store.ErrWALAuthorityUnavailable) {
			t.Fatalf("served an incompatible migration: %v", err)
		}
	})

	runtime, err := New(ctx, cfg, dependencies)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	run, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- runtime.Run(run) }()
	waitRuntime(t, done, ports[2])

	public := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: serverRoots}}, Timeout: 2 * time.Second}
	defer public.CloseIdleConnections()
	path := "https://" + ports[0] + "/iori/v1/environments/" + runtimeEnv
	request := func(token string, expected int) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := public.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != expected {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			t.Fatalf("public HTTP status %d, wanted %d (%s)", resp.StatusCode, expected, body)
		}
	}
	request(publicToken, http.StatusOK)
	request(privateToken, http.StatusUnauthorized)
	request(dualToken, http.StatusUnauthorized)
	t.Run("registration_cannot_change_scope", func(t *testing.T) {
		registration.foreign.Store(true)
		defer registration.foreign.Store(false)
		code, body := runtimeRefRequest(t, public, http.MethodGet, path, publicToken, "", "")
		if code != http.StatusServiceUnavailable || !strings.Contains(string(body), "DEPENDENCY_UNAVAILABLE") {
			t.Fatalf("foreign registration returned HTTP %d (%s)", code, body)
		}
	})
	t.Run("vault_config_values", func(t *testing.T) {
		vault.requireConfigValues(t, public, "https://"+ports[0])
	})
	t.Run("reference_readers", func(t *testing.T) {
		references.requireValidation(t, public, path, publicToken)
		references.requireMaxRoutes(t, public, path, publicToken)
		references.requireReplaceAndReplay(t, public, path, publicToken)
	})
	t.Run("resolver_at_attempt_deadline", func(t *testing.T) {
		probe := &http.Client{Transport: public.Transport, Timeout: 5 * time.Second}
		code, before := runtimeRefRequest(t, probe, http.MethodGet, path, publicToken, "", "")
		var current struct {
			Precondition string `json:"writePrecondition"`
		}
		if code != http.StatusOK || json.Unmarshal(before, &current) != nil || current.Precondition == "" {
			t.Fatalf("deployment base unavailable, HTTP %d (%s)", code, before)
		}
		references.fault.Store(refRouteAtAttemptDeadline)
		defer references.fault.Store(refAvailable)
		code, body := runtimeRefRequest(t, probe, http.MethodPost, path+":validateSpec", publicToken, "", runtimeReferenceDeclaration)
		if code != http.StatusServiceUnavailable || !strings.Contains(string(body), "DEPENDENCY_UNAVAILABLE") {
			t.Fatalf("validation at default resolver deadline: HTTP %d (%s)", code, body)
		}
		references.replace.Store(true)
		defer references.replace.Store(false)
		declaration := fmt.Sprintf(`{"writePrecondition":%q,"spec":%s}`, current.Precondition, runtimeReferenceDeclaration)
		code, body = runtimeRefRequest(t, probe, http.MethodPost, path+":replaceSpec", publicToken, "runtime-o04-route-deadline", declaration)
		if code != http.StatusServiceUnavailable || !strings.Contains(string(body), "DEPENDENCY_UNAVAILABLE") {
			t.Fatalf("mutation at default resolver deadline: HTTP %d (%s)", code, body)
		}
		code, after := runtimeRefRequest(t, probe, http.MethodGet, path, publicToken, "", "")
		var later struct {
			Precondition string `json:"writePrecondition"`
		}
		if code != http.StatusOK || json.Unmarshal(after, &later) != nil || later.Precondition != current.Precondition {
			t.Fatalf("resolver timeout changed current declaration, HTTP %d (%s)", code, after)
		}
	})

	peer, err := grpc.NewClient(ports[1], grpc.WithTransportCredentials(credentials.NewTLS(peerTLS)))
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	controller := ioriv1.NewInternalControllerServiceClient(peer)
	list := func(token string, want codes.Code) {
		t.Helper()
		call, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		call = metadata.AppendToOutgoingContext(call, "authorization", "Bearer "+token)
		if _, err := controller.ListTargets(call, &ioriv1.ListTargetsRequest{ProjectId: runtimeProject}); status.Code(err) != want {
			t.Fatalf("controller list code %s, wanted %s (%v)", status.Code(err), want, err)
		}
	}
	list(privateToken, codes.OK)
	list(publicToken, codes.Unauthenticated)
	list(dualToken, codes.Unauthenticated)

	t.Run("oci_resolver_outage", func(t *testing.T) {
		var before struct {
			Precondition string `json:"writePrecondition"`
		}
		code, body := runtimeRefRequest(t, public, http.MethodGet, path, publicToken, "", "")
		if code != http.StatusOK || json.Unmarshal(body, &before) != nil || before.Precondition == "" {
			t.Fatalf("could not read deployment precondition, HTTP %d (%s)", code, body)
		}
		ociOffline.Store(true)
		defer ociOffline.Store(false)
		for _, tc := range []struct{ suffix, key, body string }{
			{":validateSpec", "", runtimeReferenceDeclaration},
			{":replaceSpec", "runtime-o04-oci-offline", fmt.Sprintf(`{"writePrecondition":%q,"spec":%s}`, before.Precondition, runtimeReferenceDeclaration)},
		} {
			code, body := runtimeRefRequest(t, public, http.MethodPost, path+tc.suffix, publicToken, tc.key, tc.body)
			if code != http.StatusServiceUnavailable || !strings.Contains(string(body), "DEPENDENCY_UNAVAILABLE") ||
				!strings.Contains(string(body), "retry_same_request") || strings.Contains(string(body), "oci_resolver") ||
				strings.Contains(string(body), "synthetic OCI resolver outage") {
				t.Fatalf("%s exposed an incorrect outage response, HTTP %d (%s)", tc.suffix, code, body)
			}
		}
	})

	t.Run("operations_metrics", func(t *testing.T) {
		kanameOffline.Store(true)
		request(publicToken, http.StatusServiceUnavailable)
		kanameOffline.Store(false)
		walOffline.Store(true)
		request(publicToken, http.StatusServiceUnavailable)
		walOffline.Store(false)
		const unknownPath = "/unmatched/synthetic-metric-leak"
		code, _ := runtimeRefRequest(t, public, http.MethodGet, "https://"+ports[0]+unknownPath, publicToken, "", "")
		if code != http.StatusNotFound {
			t.Fatalf("unknown public path: HTTP %d", code)
		}
		code, _ = runtimeRefRequest(t, public, http.MethodGet, "https://"+ports[0]+"/metrics", publicToken, "", "")
		if code != http.StatusNotFound {
			t.Fatalf("metrics exposed on the public surface: HTTP %d", code)
		}
		ops := &http.Client{Timeout: time.Second}
		scrape, err := ops.Get("http://" + ports[2] + "/metrics")
		if err != nil {
			t.Fatal(err)
		}
		defer scrape.Body.Close()
		if scrape.StatusCode != http.StatusOK {
			t.Fatalf("operations metrics: HTTP %d", scrape.StatusCode)
		}
		const scrapeLimit = 512 << 10
		body, err := io.ReadAll(io.LimitReader(scrape.Body, scrapeLimit+1))
		if err != nil || len(body) > scrapeLimit {
			t.Fatalf("operations metrics exceeded the fixture scrape limit or failed to read: %v", err)
		}
		metrics := string(body)
		for _, series := range []string{
			`iori_http_server_handled_total{http_status="200",rpc="/kacho.cloud.iori.v1.EnvironmentService/Get",variant="default"} `,
			`iori_http_server_handled_total{http_status="401",rpc="/kacho.cloud.iori.v1.EnvironmentService/Get",variant="default"} 2`,
			`iori_http_server_handled_total{http_status="503",rpc="/kacho.cloud.iori.v1.ConfigService/Get",variant="values"} 3`,
			`iori_http_server_handled_total{http_status="404",rpc="unmatched",variant="default"} 2`,
			`iori_http_server_handling_seconds_count{outcome="ok",rpc="/kacho.cloud.iori.v1.ConfigService/Get",variant="values"} 1`,
			`iori_http_dependency_unavailable_total{dependency="kaname",rpc="/kacho.cloud.iori.v1.EnvironmentService/Get"} 2`,
			`iori_http_dependency_unavailable_total{dependency="kaname",rpc="/kacho.cloud.iori.v1.EnvironmentService/ValidateSpec"} 1`,
			`iori_http_dependency_unavailable_total{dependency="wal_authority",rpc="/kacho.cloud.iori.v1.EnvironmentService/Get"} 1`,
			`iori_http_dependency_unavailable_total{dependency="oci_resolver",rpc="/kacho.cloud.iori.v1.EnvironmentService/ValidateSpec"} 1`,
			`iori_http_dependency_unavailable_total{dependency="oci_resolver",rpc="/kacho.cloud.iori.v1.EnvironmentService/ReplaceSpec"} 1`,
			`iori_http_dependency_unavailable_total{dependency="route_resolver",rpc="/kacho.cloud.iori.v1.EnvironmentService/ValidateSpec"} 2`,
			`iori_http_dependency_unavailable_total{dependency="route_resolver",rpc="/kacho.cloud.iori.v1.EnvironmentService/ReplaceSpec"} 1`,
			`iori_http_dependency_unavailable_total{dependency="database_resolver",rpc="/kacho.cloud.iori.v1.EnvironmentService/ValidateSpec"} 1`,
			`kacho_grpc_server_handled_total{grpc_code="OK",grpc_method="ListTargets",grpc_service="kacho.cloud.iori.v1.InternalControllerService",listener="internal"} 1`,
			`kacho_grpc_server_handled_total{grpc_code="Unauthenticated",grpc_method="ListTargets",grpc_service="kacho.cloud.iori.v1.InternalControllerService",listener="internal"} 2`,
			`kacho_grpc_server_handling_seconds_count{grpc_method="ListTargets",grpc_service="kacho.cloud.iori.v1.InternalControllerService",listener="internal",outcome="ok"} 1`,
		} {
			check := series
			if !strings.HasSuffix(series, " ") {
				check += "\n"
			}
			if !strings.Contains(metrics, check) {
				t.Errorf("metrics are missing %s", series)
			}
		}
		for _, sensitive := range []string{runtimeAccount, runtimeProject, runtimeEnv, runtimeVaultItemID,
			runtimeVaultValue, publicToken, privateToken, "synthetic-metric-leak"} {
			if strings.Contains(metrics, sensitive) {
				t.Fatal("metrics contain a request-specific value")
			}
		}
	})

	stop()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("runtime did not stop within its drain budget")
	}
}

type runtimeRegistrationReader struct {
	model                      kanameregistry.ModelPin
	environment, configVersion string
	foreign                    atomic.Bool
}

func (r *runtimeRegistrationReader) CheckRegistration(_ context.Context, query kanameregistry.Query) (kanameregistry.Result, error) {
	project, account := "project:"+runtimeProject, "account:"+runtimeAccount
	environment := "iori_environment:" + runtimeEnv
	ancestry := []string{"iori_application:" + runtimeApp, project, account}
	expectedAccount, source := runtimeAccount, r.environment
	switch query.Object {
	case project:
		expectedAccount, source, ancestry = "", "", nil
	case environment:
	case runtimeVaultObject:
		source = r.configVersion
		ancestry = append([]string{environment}, ancestry...)
	default:
		return kanameregistry.Result{}, errors.New("unexpected runtime registration target")
	}
	if query.Model != r.model || query.ProjectID != runtimeProject || query.AccountID != expectedAccount ||
		query.SourceVersion != source || query.TraceID == "" || !slices.Equal(query.Ancestors, ancestry) {
		return kanameregistry.Result{}, errors.New("unexpected runtime registration scope")
	}
	if query.Object == project {
		ancestry = []string{account}
	}
	accountID := runtimeAccount
	if r.foreign.Load() {
		accountID = "foreign-runtime-account"
	}
	return kanameregistry.Result{Outcome: kanameregistry.Confirmed, Snapshot: &kanameregistry.Snapshot{
		Object: query.Object, AccountID: accountID, ProjectID: runtimeProject, Ancestors: ancestry,
		SourceVersion: source, Model: r.model, ObservedAt: time.Now(), Active: true,
	}}, nil
}

type runtimeOwners struct {
	service.RegistrationReader
	service.AssignmentPlanAuthority
	statusevidence.Authority
	ociOffline *atomic.Bool
}

func (r runtimeOwners) CheckWithEvidence(context.Context, store.Environment, *ioriv1.ApplicationSpec) (string, time.Time, error) {
	if r.ociOffline != nil && r.ociOffline.Load() {
		return "", time.Time{}, errors.New("synthetic OCI resolver outage")
	}
	return "", time.Time{}, nil
}

func (runtimeOwners) Confirmed(_ context.Context, address store.Address) (bool, error) {
	return address == (store.Address{AccountID: runtimeAccount, ProjectID: runtimeProject, ApplicationID: runtimeApp, EnvironmentID: runtimeEnv}), nil
}

func (runtimeOwners) ResolveProject(_ context.Context, id string) (service.ProjectReference, bool, error) {
	return service.ProjectReference{AccountID: runtimeAccount, ProjectID: runtimeProject}, id == runtimeProject, nil
}

func (runtimeOwners) ApplicationConfirmed(context.Context, store.Address) (bool, error) {
	return false, errors.New("unexpected application lookup")
}

type runtimeWAL struct {
	offline *atomic.Bool
	catalog *pgxpool.Pool
	calls   *atomic.Int32
}

func (w runtimeWAL) ReadWALReadiness(ctx context.Context, boundary store.WALBoundary) (error, error) {
	if w.offline != nil && w.offline.Load() || boundary.InsertLSN == "" || store.RequestClassFromContext(ctx) != store.ReadinessProbeRequest {
		return store.ErrWALAuthorityUnavailable, nil
	}
	return ctx.Err(), nil
}

func (w runtimeWAL) Open(_ context.Context, primary store.Primary) (store.WALApproval, error) {
	if w.offline != nil && w.offline.Load() {
		return store.WALApproval{}, errors.New("synthetic WAL owner outage")
	}
	return store.WALApproval{Generation: 1, Primary: primary, Standby: "controlled"}, nil
}

func (runtimeWAL) Confirm(context.Context, store.WALApproval, store.WALBoundary) error { return nil }

type runtimeIAM struct {
	iamv1.UnimplementedInternalIAMServiceServer
}

func (runtimeIAM) Check(_ context.Context, req *iamv1.CheckRequest) (*iamv1.CheckResponse, error) {
	allowed := req.GetConsistency() == iamv1.CheckRequest_HIGHER_CONSISTENCY && req.GetSubjectId() == "service_account:runtime-caller" &&
		((req.GetObject() == "iori_environment:"+runtimeEnv && (req.GetRelation() == "v_readenvironment" || req.GetRelation() == "v_writespec")) ||
			(req.GetObject() == runtimeVaultObject && (req.GetRelation() == "v_readconfig" || req.GetRelation() == "v_readconfigvalues")) ||
			(req.GetObject() == "project:"+runtimeProject && req.GetRelation() == "v_get"))
	return &iamv1.CheckResponse{Allowed: allowed}, nil
}

type runtimeProfiles struct{}

func (runtimeProfiles) ReadControllerProfile(_ context.Context, peer string) (apigrpc.ControllerProfile, bool, error) {
	profile := apigrpc.ControllerProfile{PeerURI: runtimeController, SubjectID: "service_account:runtime-caller", ClientID: "runtime-key", AccountID: runtimeAccount}
	return profile, peer == runtimeController, nil
}

func runtimeToken(t *testing.T, audience any) string {
	t.Helper()
	header := []byte(`{"typ":"at+jwt","alg":"EdDSA","kid":"runtime-issuer-key"}`)
	claims, err := json.Marshal(map[string]any{
		"iss": runtimeIssuer, "aud": audience, "sub": "runtime-caller", "jti": "runtime-attempt",
		"exp": time.Now().Add(time.Minute).Unix(), "kaname_principal_type": "service_account",
		"kaname_principal_id": "runtime-caller", "kaname_sa_key_id": "runtime-key",
		"kaname_external_id": "runtime-key", "kaname_active_account": runtimeAccount, "kaname_account_id": runtimeAccount,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	message := encode(header) + "." + encode(claims)
	return message + "." + encode(ed25519.Sign(key, []byte(message)))
}

func newRuntimeCert(t *testing.T, usage x509.ExtKeyUsage, uri string) tls.Certificate {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
	if uri != "" {
		value, err := url.Parse(uri)
		if err != nil {
			t.Fatal(err)
		}
		template.URIs = []*url.URL{value}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: private, Leaf: leaf}
}

func runtimeRoots(cert tls.Certificate) *x509.CertPool {
	roots := x509.NewCertPool()
	roots.AddCert(cert.Leaf)
	return roots
}

func runtimePorts(t *testing.T) [3]string {
	t.Helper()
	var ports [3]string
	for i := range ports {
		socket, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer socket.Close()
		ports[i] = socket.Addr().String()
	}
	return ports
}

func waitRuntime(t *testing.T, done <-chan error, port string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	client := &http.Client{Timeout: 400 * time.Millisecond}
	defer client.CloseIdleConnections()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+port+"/readyz", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		select {
		case err := <-done:
			t.Fatalf("API stopped before becoming ready: %v", err)
		case <-ctx.Done():
			t.Fatal("API did not become ready")
		case <-tick.C:
		}
	}
}

func runtimeDatabase(t *testing.T) (*pgxpool.Config, *pgxpool.Config) {
	t.Helper()
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture")
	}
	admin, err := pgxpool.ParseConfig("")
	if err != nil {
		t.Fatal(err)
	}
	admin.ConnConfig.Host, admin.ConnConfig.Port = socket, 5432
	admin.ConnConfig.User, admin.ConnConfig.Database = "iori_dl01_admin", "postgres"
	admin.ConnConfig.TLSConfig, admin.ConnConfig.Fallbacks, admin.ConnConfig.Password = nil, nil, ""
	ctx := t.Context()
	seed, err := pgxpool.NewWithConfig(ctx, admin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(seed.Close)
	var isolated bool
	err = seed.QueryRow(ctx, `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::int BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated)
	if err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL fixture required: %v", err)
	}
	if _, err := seed.Exec(ctx, `CREATE DATABASE iori_api_runtime_test`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, command := range []string{`DROP DATABASE iori_api_runtime_test`, `DROP ROLE IF EXISTS iori_runtime_fixture`} {
			if _, err := seed.Exec(cleanup, command); err != nil {
				t.Errorf("clean API runtime fixture: %v", err)
			}
		}
	})
	admin = admin.Copy()
	admin.ConnConfig.Database = "iori_api_runtime_test"
	database, err := pgxpool.NewWithConfig(ctx, admin)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := store.Migrate(ctx, database); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{
		`CREATE ROLE iori_runtime_fixture LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION`,
		`GRANT iori_runtime TO iori_runtime_fixture`,
		`INSERT INTO iori.applications (account_id, project_id, application_id, name, confirmed)
		  VALUES ('runtime-account', 'runtime-project', 'iap-00000000000000001', 'runtime-app', true)`,
		`INSERT INTO iori.environments (account_id, project_id, application_id, environment_id, name, confirmed)
		  VALUES ('runtime-account', 'runtime-project', 'iap-00000000000000001', 'ien-00000000000000001', 'runtime-env', true)`,
	} {
		if _, err := database.Exec(ctx, command); err != nil {
			t.Fatal(err)
		}
	}
	runtime := admin.Copy()
	runtime.ConnConfig.User = "iori_runtime_fixture"
	return admin, runtime
}

func runtimeKeys(t *testing.T) (*service.PreconditionKeys, *service.CursorKeys, *vaultinput.KeyRing, RegistrationPolicy, *fenceproof.Verifier) {
	t.Helper()
	preconditions, err := service.NewPreconditionKeys("current", map[string][]byte{"current": []byte(strings.Repeat("p", 32))})
	if err != nil {
		t.Fatal(err)
	}
	cursors, err := service.NewCursorKeys("current", map[string][]byte{"current": []byte(strings.Repeat("c", 32))})
	if err != nil {
		t.Fatal(err)
	}
	vault, err := vaultinput.NewKeyRing("current", map[string][]byte{"current": []byte(strings.Repeat("v", 32))})
	if err != nil {
		t.Fatal(err)
	}
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	proofs, err := regproof.NewVerifier("runtime-registration", []regproof.TrustedKey{{
		Issuer: "runtime-provisioner", KeyID: "runtime-proof", PublicKey: public,
		Scopes: []regproof.Scope{{Kind: regproof.Application, AccountID: runtimeAccount, ProjectID: runtimeProject, ProvisionerProfile: "installed"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	fence, err := fenceproof.NewVerifier("runtime-fence", []fenceproof.TrustedKey{{
		Issuer: "runtime-owner", KeyID: "runtime-proof", PublicKey: public,
		Scopes: []fenceproof.Scope{{Kind: "workloads", TargetID: "runtime-target", Mechanism: "previous_writer_stopped"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	policy := RegistrationPolicy{
		CatalogRevision: "runtime-catalog", ModelRevision: "42", ModelDigest: "sha256:" + strings.Repeat("0", 64),
		Provisioners: []service.ProvisionerProfile{{SubjectID: "service_account:runtime-provisioner", ClientID: "runtime-provisioner-key", Name: "installed"}},
		Proofs:       proofs,
	}
	return preconditions, cursors, vault, policy, fence
}

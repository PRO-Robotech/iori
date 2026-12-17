// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"bytes"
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
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apiserver"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kanameregistry"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/vaultpath"
	"github.com/PRO-Robotech/iori/internal/wirejson"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	d5RuntimeConfigs    = "/iori/v1/configs"
	d5RuntimeVaultAud   = "https://vault.runtime.test"
	d5RuntimeGuardPeer  = "spiffe://runtime.test/vault-guard"
	d5RuntimeGuardIAM   = "spiffe://runtime.test/vault-guard-kaname"
	d5RuntimeDispatch   = "spiffe://runtime.test/iori-vault-dispatch"
	d5RuntimeVaultKey   = "runtime-vault-key"
	d5RuntimeForeignKey = "runtime-vault-foreign-key"
	d5RuntimeUser       = "runtime-reader"
	d5RuntimePortal     = "runtime-portal"
	d5RuntimeVaultUser  = "runtime-vault-portal"
	d5RuntimeValue      = "d5-controlled-config-v1"
	d5RuntimeUpdated    = "d5-controlled-config-v2"
)

func TestD5ProtectedVaultHTTPS(t *testing.T) {
	f := startD5ProtectedRuntime(t)
	ctx := t.Context()
	createBody := fmt.Sprintf(`{"environmentId":%q,"name":"protected-config","values":{"SETTING":%q}}`, runtimeEnv, d5RuntimeValue)
	const createKey = "d5-protected-create"
	for _, tc := range []struct{ name, credential string }{
		{"absent", ""},
		{"other subject", f.kaname.foreignToken},
		{"wrong audience", f.kaname.publicToken},
		{"bad signature", strings.Join(strings.Split(f.kaname.vaultToken, ".")[:2], ".") + ".AAAA"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reply := f.call(t, http.MethodPost, d5RuntimeConfigs, createBody, createKey, tc.credential)
			reply.require(t, http.StatusUnauthorized, "AUTHN_REQUIRED")
			if len(f.vault.observations()) != 0 || f.attempts.count() != 0 {
				t.Fatal("invalid second credential reached the guard ledger or Vault")
			}
		})
	}
	if f.kaname.foreignChecks.Load() == 0 {
		t.Fatal("the valid foreign credential was rejected before Kaname authentication")
	}
	var invalidIntents int
	if err := f.admin.QueryRow(ctx, "SELECT count(*) FROM iori.vault_intents").Scan(&invalidIntents); err != nil || invalidIntents != 0 {
		t.Fatalf("invalid second credential reserved a write: count=%d err=%v", invalidIntents, err)
	}

	create := f.call(t, http.MethodPost, d5RuntimeConfigs, createBody, createKey, f.kaname.vaultToken)
	createOp, item := create.mutation(t, "created", 1)
	id := item.GetId()
	f.registerConfig(t, id)
	path := d5RuntimeConfigs + "/" + id
	base := runtimeAccount + "/" + runtimeProject + "/" + runtimeEnv + "/config/" + id
	f.requireCommitted(t, createKey, createOp.GetId(), id, base+"/1")
	f.requireReplay(t, createOp, "created", 1, http.MethodPost, d5RuntimeConfigs, createBody, createKey)
	f.readConfig(t, path, id, 1, d5RuntimeValue)

	const updateKey = "d5-protected-update"
	updateBody := fmt.Sprintf(`{"expectedVersion":"1","values":{"SETTING":%q}}`, d5RuntimeUpdated)
	f.vault.loseNextWriteReply.Store(true)
	update := f.call(t, http.MethodPatch, path, updateBody, updateKey, f.kaname.vaultToken)
	updateOp, updated := update.mutation(t, "updated", 2)
	if updated.GetId() != id {
		t.Fatal("update changed the item identity")
	}
	f.requireCommitted(t, updateKey, updateOp.GetId(), id, base+"/2")
	f.requireReplay(t, updateOp, "updated", 2, http.MethodPatch, path, updateBody, updateKey)
	changedBody := strings.Replace(updateBody, d5RuntimeUpdated, "d5-different-value-same-key", 1)
	f.call(t, http.MethodPatch, path, changedBody, updateKey, f.kaname.vaultToken).
		require(t, http.StatusConflict, "IDEMPOTENCY_CONFLICT")
	read := f.callAs(t, http.MethodGet, path+"?includeValues=true", "", "", f.kaname.humanPublicToken, f.kaname.humanVaultToken)
	f.requireReadConfig(t, read, id, 2, d5RuntimeUpdated, "user:"+d5RuntimeUser, d5RuntimePortal)
	if got := f.projection.humanReads.Load(); got != 4 {
		t.Fatalf("human Config v2 should observe two pending ACLs, then one applied ACL at the API and one at the guard, got %d reads", got)
	}

	beforeVault, beforeAttempts := len(f.vault.observations()), f.attempts.count()
	f.kaname.denyGuard.Store(true)
	blocked := f.call(t, http.MethodGet, path+"?includeValues=true", "", "", f.kaname.vaultToken)
	f.kaname.denyGuard.Store(false)
	blocked.require(t, http.StatusNotFound, "TARGET_NOT_FOUND")
	if f.kaname.guardDenials.Load() != 1 || len(f.vault.observations()) != beforeVault || f.attempts.count() != beforeAttempts {
		t.Fatal("revoked IAM at the protected guard did not stop before the ledger and Vault")
	}

	const deleteKey = "d5-protected-delete"
	deletePath := path + "?expectedVersion=2"
	deleted := f.call(t, http.MethodDelete, deletePath, "", deleteKey, f.kaname.vaultToken)
	deleteOp, tombstone := deleted.mutation(t, "deleted", 2)
	if tombstone.GetId() != id {
		t.Fatal("delete changed the item identity")
	}
	retirePath := base + "/retire/2/" + deleteOp.GetId()
	f.requireCommitted(t, deleteKey, deleteOp.GetId(), id, retirePath)
	f.requireReplay(t, deleteOp, "deleted", 2, http.MethodDelete, deletePath, "", deleteKey)
	f.call(t, http.MethodGet, path+"?includeValues=true", "", "", f.kaname.vaultToken).
		require(t, http.StatusNotFound, "TARGET_NOT_FOUND")

	want := []d5VaultObservation{
		{http.MethodPost, "data", base + "/1", ""},
		{http.MethodGet, "data", base + "/1", "version=1"},
		{http.MethodPost, "data", base + "/2", ""},
		{http.MethodGet, "subkeys", base + "/2", "version=1"},
		{http.MethodGet, "data", base + "/2", "version=1"},
		{http.MethodPost, "data", retirePath, ""},
	}
	if got := f.vault.observations(); !slices.Equal(got, want) || f.attempts.count() != len(want) {
		t.Fatalf("wanted exact protected Vault operations and one consumption each, got %+v (%d attempts)", got, f.attempts.count())
	}
	f.requireDurableState(t, id, retirePath)
}

type d5ProtectedFixture struct {
	client       *http.Client
	api          string
	admin        *pgxpool.Pool
	kaname       *d5Kaname
	registration *d5Registration
	vault        *d5Vault
	attempts     *d5AttemptLedger
	projection   *d5Projection
}

func startD5ProtectedRuntime(t *testing.T) *d5ProtectedFixture {
	t.Helper()
	adminConfig, database := runtimeDatabase(t)
	admin, err := pgxpool.NewWithConfig(t.Context(), adminConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	var source time.Time
	if err := admin.QueryRow(t.Context(), "SELECT created_at FROM iori.environments WHERE environment_id=$1", runtimeEnv).Scan(&source); err != nil {
		t.Fatal(err)
	}
	preconditions, cursors, keys, policy, fence := runtimeKeys(t)
	registration := &d5Registration{runtimeRegistrationReader: runtimeRegistrationReader{
		model:       kanameregistry.ModelPin{Revision: policy.ModelRevision, Digest: policy.ModelDigest},
		environment: source.UTC().Truncate(time.Second).Format(time.RFC3339),
	}}
	kaname, primary, vaultAdmission, guardAdmission := startD5Kaname(t, registration)
	references := newRuntimeReferences(t, &atomic.Bool{})
	installation := references.owners.InstallationID
	attempts := &d5AttemptLedger{seen: make(map[string]time.Time)}
	upstream := &d5Vault{t: t, bearer: kaname.vaultToken, humanBearer: kaname.humanVaultToken,
		attempts: attempts, docs: make(map[string]map[string]string)}
	upstreamTLS := httptest.NewTLSServer(upstream)
	t.Cleanup(upstreamTLS.Close)
	vaultRoots := x509.NewCertPool()
	vaultRoots.AddCert(upstreamTLS.Certificate())

	_, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bodyKey := bytes.Repeat([]byte{0x35}, 32)
	transport := vaultkv.Config{Endpoint: vaultkv.Endpoint{Origin: upstreamTLS.URL, Namespace: runtimeVaultNS,
		KVMount: runtimeVaultKV, AuthMode: vaultkv.AuthProtectedOAuth}, Timeout: 3 * time.Second}
	signing := vaultgrant.SigningKey{Issuer: "d5-runtime-iori", KeyID: "d5-runtime-proof", Key: signingKey}
	const proofAudience = "d5-runtime-protected-route"
	clientBindings := map[string]string{runtimeVaultClient: d5RuntimeVaultKey, d5RuntimePortal: d5RuntimeVaultUser}
	profile := vaultgrant.Profile{InstallationID: installation, KVMount: runtimeVaultKV,
		VaultProfileDigest: runtimeVaultHash("d5 runtime Vault profile"), VaultAudience: d5RuntimeVaultAud, AuthMode: vaultkv.AuthProtectedOAuth}
	verifier, err := vaultgrant.NewProtectedProofVerifier(vaultgrant.ProtectedProofConfig{
		Profile: profile, Endpoint: transport.Endpoint, Audience: proofAudience, OAuthIssuer: runtimeIssuer,
		ClientBindings: clientBindings, BodyKeyID: "d5-runtime-body", BodyKey: bodyKey,
	}, vaultgrant.RoleKey{Issuer: signing.Issuer, KeyID: signing.KeyID, Key: signing.Key.Public().(ed25519.PublicKey)})
	if err != nil {
		t.Fatal(err)
	}
	projection := &d5Projection{installation: installation, profileDigest: profile.VaultProfileDigest}
	guardAuthority, err := access.NewDirectKaname(guardAdmission)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = guardAuthority.Close() })
	guard, err := vaultpath.NewHandler(vaultpath.Config{Endpoint: transport.Endpoint, CallerURI: d5RuntimeDispatch,
		RootCAs: vaultRoots, Timeout: 3 * time.Second}, guardAuthority, verifier, projection, attempts)
	if err != nil {
		t.Fatal(err)
	}
	guardCert := newRuntimeCert(t, x509.ExtKeyUsageServerAuth, d5RuntimeGuardPeer)
	dispatchCert := newRuntimeCert(t, x509.ExtKeyUsageClientAuth, d5RuntimeDispatch)
	guardServer := httptest.NewUnstartedServer(guard)
	guardServer.TLS = &tls.Config{Certificates: []tls.Certificate{guardCert}, ClientCAs: runtimeRoots(dispatchCert),
		ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	guardServer.StartTLS()
	t.Cleanup(guardServer.Close)
	dispatcher, err := vaultpath.NewClient(vaultpath.ClientConfig{Endpoint: transport.Endpoint, Origin: guardServer.URL,
		PeerURI: d5RuntimeGuardPeer, ClientCertificate: dispatchCert, RootCAs: runtimeRoots(guardCert), Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}

	apiCert := newRuntimeCert(t, x509.ExtKeyUsageServerAuth, "")
	controllerCert := newRuntimeCert(t, x509.ExtKeyUsageClientAuth, runtimeController)
	ports := runtimePorts(t)
	private := primary
	private.Audience = runtimePrivate
	private.PortalClientID = ""
	cfg := Config{
		Database: database, PublicKaname: primary, PrivateKaname: private, Controllers: runtimeProfiles{},
		Registration: policy, AssignmentProof: fence, Preconditions: preconditions, Cursors: cursors, VaultKeys: keys,
		ReferenceOwners: references.owners,
		Listeners: apiserver.Config{PublicAddress: ports[0], PrivateAddress: ports[1], OpsAddress: ports[2],
			PublicCertificate: apiCert, PrivateCertificate: apiCert, ControllerRoots: runtimeRoots(controllerCert), ShutdownTimeout: 2 * time.Second},
		Vault: VaultConfig{Transport: transport, InstallationID: installation, ProfileDigest: profile.VaultProfileDigest,
			MetadataKey: signing, Protected: &ProtectedVaultConfig{Admission: vaultAdmission, ProofAudience: proofAudience,
				ClientBindings: clientBindings, BodyKeyID: "d5-runtime-body", BodyKey: bodyKey}},
	}
	owners := runtimeOwners{}
	rt, err := New(t.Context(), cfg, Authorities{WAL: runtimeWAL{}, KanameRegistration: registration,
		Manifests: owners, Assignments: owners, StatusEvidence: owners,
		Vault: VaultAuthorities{Projection: projection, Route: dispatcher}})
	if err != nil {
		t.Fatal(err)
	}
	run, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		defer close(done)
		done <- rt.Run(run)
	}()
	t.Cleanup(func() {
		stop()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(4 * time.Second):
			t.Error("protected runtime did not drain")
		}
		if err := rt.Close(); err != nil {
			t.Error(err)
		}
	})
	waitRuntime(t, done, ports[2])
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: runtimeRoots(apiCert)}}}
	t.Cleanup(client.CloseIdleConnections)
	return &d5ProtectedFixture{client: client, api: "https://" + ports[0], admin: admin,
		kaname: kaname, registration: registration, vault: upstream, attempts: attempts, projection: projection}
}

type d5RegisteredItem struct{ id, source string }

type d5Registration struct {
	runtimeRegistrationReader
	item atomic.Pointer[d5RegisteredItem]
}

func (r *d5Registration) CheckRegistration(ctx context.Context, query kanameregistry.Query) (kanameregistry.Result, error) {
	kind, id, _ := strings.Cut(query.Object, ":")
	if kind != "iori_config" {
		return r.runtimeRegistrationReader.CheckRegistration(ctx, query)
	}
	ancestors := []string{"iori_environment:" + runtimeEnv, "iori_application:" + runtimeApp,
		"project:" + runtimeProject, "account:" + runtimeAccount}
	if query.Model != r.model || query.AccountID != runtimeAccount || query.ProjectID != runtimeProject ||
		query.TraceID == "" || !slices.Equal(query.Ancestors, ancestors) || !strings.HasPrefix(id, "icf-") {
		return kanameregistry.Result{}, errors.New("unexpected protected Config registration scope")
	}
	outcome := kanameregistry.NeverRegistered
	if item := r.item.Load(); item != nil && item.id == id {
		if item.source != query.SourceVersion {
			return kanameregistry.Result{}, errors.New("protected operation changed the Config registration version")
		}
		outcome = kanameregistry.Confirmed
	}
	return kanameregistry.Result{Outcome: outcome, Snapshot: &kanameregistry.Snapshot{
		Object: query.Object, AccountID: runtimeAccount, ProjectID: runtimeProject, Ancestors: ancestors,
		SourceVersion: query.SourceVersion, Model: r.model, Active: outcome == kanameregistry.Confirmed, HistoryComplete: true, ObservedAt: time.Now(),
	}}, nil
}

func (f *d5ProtectedFixture) registerConfig(t *testing.T, id string) {
	t.Helper()
	var source time.Time
	if err := f.admin.QueryRow(t.Context(), "SELECT source_at FROM iori.vault_items WHERE item_id=$1", id).Scan(&source); err != nil {
		t.Fatal(err)
	}
	f.registration.item.Store(&d5RegisteredItem{id: id, source: source.UTC().Truncate(time.Second).Format(time.RFC3339)})
}

type d5Kaname struct {
	iamv1.UnimplementedInternalIAMServiceServer
	iamv1.UnimplementedInternalSessionRevocationsServiceServer
	registration                          *d5Registration
	publicToken, vaultToken, foreignToken string
	humanPublicToken, humanVaultToken     string
	foreignChecks, guardDenials           atomic.Int32
	denyGuard                             atomic.Bool
}

func startD5Kaname(t *testing.T, registration *d5Registration) (*d5Kaname, access.KanameConfig, access.KanameConfig, access.KanameConfig) {
	t.Helper()
	public, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	expiry := time.Now().Add(3 * time.Minute)
	f := &d5Kaname{registration: registration,
		publicToken:      d5SignedBearer(t, signingKey, expiry, runtimePublic, "runtime-caller", runtimeVaultClient),
		vaultToken:       d5SignedBearer(t, signingKey, expiry, d5RuntimeVaultAud, "runtime-caller", d5RuntimeVaultKey),
		foreignToken:     d5SignedBearer(t, signingKey, expiry, d5RuntimeVaultAud, "runtime-foreign", d5RuntimeForeignKey),
		humanPublicToken: d5SignedBearer(t, signingKey, expiry, runtimePublic, d5RuntimeUser, d5RuntimePortal),
		humanVaultToken:  d5SignedBearer(t, signingKey, expiry, d5RuntimeVaultAud, d5RuntimeUser, d5RuntimeVaultUser),
	}
	kanameCert := newRuntimeCert(t, x509.ExtKeyUsageServerAuth, "")
	ioriCert := newRuntimeCert(t, x509.ExtKeyUsageClientAuth, "spiffe://runtime.test/api-kaname")
	vaultCert := newRuntimeCert(t, x509.ExtKeyUsageClientAuth, "spiffe://runtime.test/api-vault-kaname")
	guardCert := newRuntimeCert(t, x509.ExtKeyUsageClientAuth, d5RuntimeGuardIAM)
	roots := runtimeRoots(ioriCert)
	roots.AddCert(vaultCert.Leaf)
	roots.AddCert(guardCert.Leaf)
	serverTLS := &tls.Config{Certificates: []tls.Certificate{kanameCert}, ClientCAs: roots,
		ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	inspect := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/internal/tokens/introspect" || r.ParseForm() != nil {
			http.Error(w, "invalid introspection call", http.StatusBadRequest)
			return
		}
		token := r.PostForm.Get("token")
		active := time.Now().Before(expiry) && (token == f.publicToken || token == f.vaultToken || token == f.foreignToken ||
			token == f.humanPublicToken || token == f.humanVaultToken)
		if active {
			signingInput, signature, _ := strings.Cut(token, ".")
			claims, signature, _ := strings.Cut(signature, ".")
			raw, err := base64.RawURLEncoding.Strict().DecodeString(signature)
			active = err == nil && ed25519.Verify(public, []byte(signingInput+"."+claims), raw)
		}
		if active && token == f.foreignToken {
			f.foreignChecks.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]bool{"active": active})
	}))
	inspect.TLS = serverTLS.Clone()
	inspect.StartTLS()
	t.Cleanup(inspect.Close)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	iam := grpc.NewServer(grpc.Creds(credentials.NewTLS(serverTLS)))
	iamv1.RegisterInternalIAMServiceServer(iam, f)
	iamv1.RegisterInternalSessionRevocationsServiceServer(iam, f)
	go func() { _ = iam.Serve(listener) }()
	t.Cleanup(iam.Stop)

	admission := func(cert tls.Certificate, audience string, clients map[string]string) access.KanameConfig {
		return access.KanameConfig{Issuer: runtimeIssuer, Audience: audience,
			IntrospectionURL: inspect.URL + "/internal/tokens/introspect", IAMAddress: listener.Addr().String(),
			TLSConfig:             &tls.Config{Certificates: []tls.Certificate{cert}, RootCAs: runtimeRoots(kanameCert), MinVersion: tls.VersionTLS13},
			ServiceAccountClients: clients, Timeout: time.Second}
	}
	primary := admission(ioriCert, runtimePublic, map[string]string{runtimeVaultClient: "runtime-caller"})
	primary.PortalClientID = d5RuntimePortal
	vaultClients := map[string]string{d5RuntimeVaultKey: "runtime-caller", d5RuntimeForeignKey: "runtime-foreign"}
	vault := admission(vaultCert, d5RuntimeVaultAud, vaultClients)
	vault.RequireDirectAudience = true
	vault.PortalClientID = d5RuntimeVaultUser
	guard := admission(guardCert, d5RuntimeVaultAud, vaultClients)
	guard.PortalClientID = d5RuntimeVaultUser
	return f, primary, vault, guard
}

func d5SignedBearer(t *testing.T, key ed25519.PrivateKey, expiry time.Time, aud, subject, client string) string {
	t.Helper()
	claims := map[string]any{
		"iss": runtimeIssuer, "sub": subject, "aud": []string{aud}, "jti": "d5-" + client, "exp": expiry.Unix(),
		"kaname_principal_type": "service_account", "kaname_principal_id": subject,
		"kaname_sa_key_id": client, "kaname_external_id": client,
		"kaname_active_account": runtimeAccount, "kaname_account_id": runtimeAccount,
	}
	if subject == d5RuntimeUser {
		delete(claims, "kaname_sa_key_id")
		delete(claims, "kaname_external_id")
		delete(claims, "kaname_account_id")
		claims["kaname_principal_type"] = "user"
		claims["client_id"] = client
		claims["acr"] = "2"
		claims["auth_time"] = expiry.Add(-3 * time.Minute).Unix()
	}
	value, err := runtimeVaultJWS("EdDSA", "d5-runtime-kaname", "at+jwt", claims, func(input []byte) ([]byte, error) {
		return ed25519.Sign(key, input), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func (f *d5Kaname) IsRevoked(_ context.Context, req *iamv1.IsRevokedRequest) (*iamv1.IsRevokedResponse, error) {
	jti := req.GetTokenJti()
	return &iamv1.IsRevokedResponse{Revoked: jti != "d5-"+d5RuntimePortal && jti != "d5-"+d5RuntimeVaultUser}, nil
}

func (f *d5Kaname) Check(ctx context.Context, req *iamv1.CheckRequest) (*iamv1.CheckResponse, error) {
	human := req.GetSubjectId() == "user:"+d5RuntimeUser
	if (!human && req.GetSubjectId() != runtimeVaultSubject) || req.GetConsistency() != iamv1.CheckRequest_HIGHER_CONSISTENCY || req.GetTraceId() == "" {
		return &iamv1.CheckResponse{}, nil
	}
	allowed := false
	switch req.GetObject() {
	case "project:" + runtimeProject:
		allowed = req.GetRelation() == "v_get"
	case "iori_environment:" + runtimeEnv:
		allowed = req.GetRelation() == "v_readenvironment" || (!human && req.GetRelation() == "v_createconfig")
	default:
		item := f.registration.item.Load()
		if item != nil && req.GetObject() == "iori_config:"+item.id {
			switch req.GetRelation() {
			case "v_readconfig", "v_readconfigvalues":
				allowed = true
			case "v_updateconfig", "v_deleteconfig":
				allowed = !human
			}
		}
	}
	p, present := peer.FromContext(ctx)
	if allowed && present && f.denyGuard.Load() && req.GetRelation() == "v_readconfigvalues" {
		state, tlsPeer := p.AuthInfo.(credentials.TLSInfo)
		if tlsPeer && len(state.State.PeerCertificates) != 0 && ownerhttp.MatchesPeerURI(state.State.PeerCertificates[0], d5RuntimeGuardIAM) {
			f.guardDenials.Add(1)
			allowed = false
		}
	}
	return &iamv1.CheckResponse{Allowed: allowed}, nil
}

type d5Projection struct {
	installation, profileDigest string
	humanReads                  atomic.Int32
}

func (p *d5Projection) ReadApplied(ctx context.Context, scope vaultgrant.Scope, digest string) (vaultgrant.AppliedProjection, error) {
	human := scope.SubjectID == "user:"+d5RuntimeUser && scope.ClientID == d5RuntimeVaultUser &&
		scope.RPC == ioriv1.ConfigService_Get_FullMethodName && scope.Version == "2"
	serviceAccount := scope.SubjectID == runtimeVaultSubject && scope.ClientID == d5RuntimeVaultKey
	if ctx.Err() != nil || scope.InstallationID != p.installation || scope.VaultProfileDigest != p.profileDigest ||
		scope.VaultAudience != d5RuntimeVaultAud || (!serviceAccount && !human) ||
		scope.AccountID != runtimeAccount || scope.ProjectID != runtimeProject || scope.ApplicationID != runtimeApp ||
		scope.EnvironmentID != runtimeEnv || scope.Kind != "config" || len(scope.Authorizations) == 0 ||
		!jwsv1.ValidJTI(scope.AttemptID) || len(digest) != 71 || !strings.HasPrefix(digest, "sha256:") {
		return vaultgrant.AppliedProjection{}, errors.New("unexpected protected projection scope")
	}
	if human && p.humanReads.Add(1) <= 2 {
		return vaultgrant.AppliedProjection{}, vaultkv.ErrConfigACLNotApplied
	}
	return vaultgrant.AppliedProjection{Revision: "9", Digest: runtimeVaultHash("d5 applied projection")}, nil
}

type d5AttemptLedger struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

func (l *d5AttemptLedger) Consume(ctx context.Context, id string, expiresAt time.Time) (bool, error) {
	now := time.Now()
	if ctx.Err() != nil || !jwsv1.ValidJTI(id) || !expiresAt.After(now) || expiresAt.After(now.Add(vaultkv.MaxOperationTime)) {
		return false, errors.New("invalid protected attempt")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, used := l.seen[id]; used {
		return false, nil
	}
	l.seen[id] = expiresAt
	return true, nil
}

func (l *d5AttemptLedger) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.seen)
}

type d5VaultObservation struct{ method, route, path, query string }

type d5Vault struct {
	t                  *testing.T
	bearer             string
	humanBearer        string
	attempts           *d5AttemptLedger
	mu                 sync.Mutex
	docs               map[string]map[string]string
	log                []d5VaultObservation
	loseNextWriteReply atomic.Bool
}

func (v *d5Vault) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	v.mu.Lock()
	defer v.mu.Unlock()
	relative, mounted := strings.CutPrefix(r.URL.Path, "/v1/"+runtimeVaultKV+"/")
	route, path, hasPath := strings.Cut(relative, "/")
	vaultToken := r.Header.Values("X-Vault-Token")
	humanRead := r.Method == http.MethodGet && route == "data" && slices.Equal(vaultToken, []string{v.humanBearer})
	if !mounted || !hasPath || path == "" || r.TLS == nil || r.TLS.Version != tls.VersionTLS13 ||
		(!humanRead && !slices.Equal(vaultToken, []string{v.bearer})) ||
		r.Header.Get("X-Vault-Namespace") != runtimeVaultNS || r.Header.Get(vaultpath.ProofHeader) != "" ||
		r.Header.Get("Authorization") != "" || v.attempts.count() != len(v.log)+1 {
		v.t.Error("Vault received an unconsumed or incorrectly scoped protected request")
		http.Error(w, "fixture rejected request", http.StatusBadRequest)
		return
	}
	v.log = append(v.log, d5VaultObservation{r.Method, route, path, r.URL.RawQuery})
	w.Header().Set("Content-Type", "application/json")
	const metadata = `"version":1,"destroyed":false,"deletion_time":""`
	switch {
	case r.Method == http.MethodPost && route == "data" && r.URL.RawQuery == "":
		v.write(w, r, path)
	case r.Method == http.MethodGet && r.URL.RawQuery == "version=1" && (route == "data" || route == "subkeys"):
		doc, exists := v.docs[path]
		if !exists {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"errors":[]}`)
			return
		}
		value := any(doc)
		field := "data"
		if route == "subkeys" {
			subkeys := make(map[string]any, len(doc))
			for key := range doc {
				subkeys[key] = nil
			}
			field, value = "subkeys", subkeys
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			v.t.Error(err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = fmt.Fprintf(w, `{"data":{"metadata":{%s},%q:%s}}`, metadata, field, encoded)
	default:
		v.t.Error("unexpected protected KV method or physical version")
		w.WriteHeader(http.StatusBadRequest)
	}
}

func (v *d5Vault) write(w http.ResponseWriter, r *http.Request, path string) {
	var input struct {
		Options map[string]int    `json:"options"`
		Data    map[string]string `json:"data"`
	}
	if json.NewDecoder(r.Body).Decode(&input) != nil || !maps.Equal(input.Options, map[string]int{"cas": 0}) ||
		!d5VaultMarker(input.Data) || (strings.Contains(path, "/retire/") && len(input.Data) != 1) {
		v.t.Error("protected write lacked CAS=0 or its canonical operation marker")
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if _, exists := v.docs[path]; exists {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"errors":["check-and-set parameter did not match the current version"]}`)
		return
	}
	v.docs[path] = input.Data
	if v.loseNextWriteReply.Swap(false) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, `{"errors":["controlled lost CAS response"]}`)
		return
	}
	_, _ = io.WriteString(w, `{"data":{"version":1,"destroyed":false,"deletion_time":""}}`)
}

func d5VaultMarker(doc map[string]string) bool {
	found := false
	for key, value := range doc {
		nonce, marker := strings.CutPrefix(key, vaultkv.MarkerPrefix)
		if marker {
			canonical, err := vaultkv.MarkerName(nonce)
			if err != nil || canonical != key || value != "1" || found {
				return false
			}
			found = true
		}
	}
	return found
}

func (v *d5Vault) observations() []d5VaultObservation {
	v.mu.Lock()
	defer v.mu.Unlock()
	return slices.Clone(v.log)
}

type d5HTTPReply struct {
	status int
	header http.Header
	body   []byte
}

func (f *d5ProtectedFixture) call(t *testing.T, method, path, body, key, vaultCredential string) d5HTTPReply {
	t.Helper()
	return f.callAs(t, method, path, body, key, f.kaname.publicToken, vaultCredential)
}

func (f *d5ProtectedFixture) callAs(t *testing.T, method, path, body, key, publicCredential, vaultCredential string) d5HTTPReply {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, f.api+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+publicCredential)
	if vaultCredential != "" {
		req.Header.Set(wirejson.VaultAuthorizationHeader, "Bearer "+vaultCredential)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	response, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 64<<10))
	if err != nil {
		t.Fatal(err)
	}
	return d5HTTPReply{status: response.StatusCode, header: response.Header, body: raw}
}

func (r d5HTTPReply) require(t *testing.T, status int, reason string) {
	t.Helper()
	if r.status != status || (reason != "" && !bytes.Contains(r.body, []byte(reason))) {
		t.Fatalf("HTTP status=%d, want %d %s: %s", r.status, status, reason, r.body)
	}
}

func (r d5HTTPReply) mutation(t *testing.T, result string, version int64) (*operation.Operation, *ioriv1.VaultItemMetadata) {
	t.Helper()
	r.require(t, http.StatusOK, "")
	var op operation.Operation
	var receipt ioriv1.VaultItemMutationReceipt
	if err := protojson.Unmarshal(r.body, &op); err != nil || !op.GetDone() || op.GetId() == "" ||
		op.GetResponse() == nil || op.GetResponse().UnmarshalTo(&receipt) != nil ||
		receipt.GetResult() != result || receipt.GetItem().GetVersion() != version ||
		receipt.GetItem().GetAddress().GetEnvironmentId() != runtimeEnv || r.header.Get("Cache-Control") != "no-store" ||
		bytes.Contains(r.body, []byte(d5RuntimeValue)) || bytes.Contains(r.body, []byte(d5RuntimeUpdated)) {
		t.Fatalf("invalid %s mutation receipt for logical version %d", result, version)
	}
	return &op, receipt.GetItem()
}

func (f *d5ProtectedFixture) requireCommitted(t *testing.T, key, operationID, id, path string) {
	t.Helper()
	var count int
	if err := f.admin.QueryRow(t.Context(), `SELECT count(*) FROM iori.vault_intents
		WHERE idempotency_key=$1 AND operation_id=$2 AND item_id=$3 AND path=$4 AND state='COMMITTED'
		  AND subject_id=$5 AND client_id=$6 AND octet_length(request_mac)=32`,
		key, operationID, id, path, runtimeVaultSubject, runtimeVaultClient).Scan(&count); err != nil || count != 1 {
		t.Fatalf("mutation intent %s did not commit as the original public actor: count=%d err=%v", key, count, err)
	}
}

func (f *d5ProtectedFixture) requireReplay(t *testing.T, first *operation.Operation, result string, version int64, method, path, body, key string) {
	t.Helper()
	beforeVault, beforeAttempts := len(f.vault.observations()), f.attempts.count()
	retry, _ := f.call(t, method, path, body, key, f.kaname.vaultToken).mutation(t, result, version)
	if !proto.Equal(first, retry) || len(f.vault.observations()) != beforeVault || f.attempts.count() != beforeAttempts {
		t.Fatalf("exact replay for %s changed the receipt or dispatched another protected operation", key)
	}
}

func (f *d5ProtectedFixture) readConfig(t *testing.T, path, id string, version int64, value string) {
	t.Helper()
	reply := f.call(t, http.MethodGet, path+"?includeValues=true", "", "", f.kaname.vaultToken)
	f.requireReadConfig(t, reply, id, version, value, runtimeVaultSubject, runtimeVaultClient)
}

func (f *d5ProtectedFixture) requireReadConfig(t *testing.T, reply d5HTTPReply, id string, version int64, value, subject, client string) {
	t.Helper()
	reply.require(t, http.StatusOK, "")
	var config ioriv1.GetConfigResponse
	if err := protojson.Unmarshal(reply.body, &config); err != nil || config.GetConfig().GetId() != id ||
		config.GetConfig().GetVersion() != version || config.GetConfig().GetRegistration() != "registered" ||
		!maps.Equal(config.GetValues(), map[string]string{"SETTING": value}) || reply.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("invalid protected Config read for logical version %d", version)
	}
	requestID := reply.header.Get("X-Request-Id")
	var count int
	if err := f.admin.QueryRow(t.Context(), `SELECT count(*) FROM iori.vault_read_audit
		WHERE item_id=$1 AND request_id=$2 AND version=$3 AND subject_id=$4 AND client_id=$5`,
		id, requestID, version, subject, client).Scan(&count); err != nil || requestID == "" || count != 1 {
		t.Fatalf("missing durable Config disclosure audit, count=%d, err=%v", count, err)
	}
}

func (f *d5ProtectedFixture) requireDurableState(t *testing.T, id, retirePath string) {
	t.Helper()
	var version int64
	var deleted bool
	var versions, audits int
	var plaintext bool
	if err := f.admin.QueryRow(t.Context(), `SELECT current_version, deleted_at IS NOT NULL,
		(SELECT count(*) FROM iori.vault_versions WHERE item_id=$1),
		(SELECT count(*) FROM iori.vault_read_audit WHERE item_id=$1),
		EXISTS (SELECT 1 FROM (SELECT to_jsonb(v)::text AS doc FROM iori.vault_items v
			UNION ALL SELECT to_jsonb(v)::text FROM iori.vault_intents v
			UNION ALL SELECT to_jsonb(v)::text FROM iori.vault_versions v
			UNION ALL SELECT to_jsonb(v)::text FROM iori.vault_read_audit v
			UNION ALL SELECT to_jsonb(v)::text FROM iori.operation_receipts v) rows
			WHERE strpos(doc,$2)>0 OR strpos(doc,$3)>0)
		FROM iori.vault_items WHERE item_id=$1`, id, d5RuntimeValue, d5RuntimeUpdated).
		Scan(&version, &deleted, &versions, &audits, &plaintext); err != nil ||
		version != 2 || !deleted || versions != 2 || audits != 2 || plaintext {
		t.Fatalf("unexpected durable protected state: version=%d deleted=%t versions=%d audits=%d plaintext=%t err=%v",
			version, deleted, versions, audits, plaintext, err)
	}
	f.vault.mu.Lock()
	defer f.vault.mu.Unlock()
	if len(f.vault.docs) != 3 || len(f.vault.docs[retirePath]) != 1 || !d5VaultMarker(f.vault.docs[retirePath]) {
		t.Fatal("delete did not persist a marker-only retire document beside the two immutable versions")
	}
}

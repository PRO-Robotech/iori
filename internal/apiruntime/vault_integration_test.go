// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/google/uuid"
	"github.com/gowebpki/jcs"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	runtimeVaultItemID  = "icf-00000000000000001"
	runtimeVaultObject  = "iori_config:" + runtimeVaultItemID
	runtimeVaultSubject = "service_account:runtime-caller"
	runtimeVaultClient  = "runtime-key"
	runtimeVaultValue   = "runtime-config-value"
	runtimeVaultToken   = "fixture-single-use-vault-token"
	runtimeVaultLogin   = "/v1/auth/jwt/runtime/login"
	runtimeVaultRole    = "/v1/read-back-role"
	runtimeVaultPeer    = "spiffe://runtime.test/vault-role-owner"
	runtimeVaultKV      = "runtime-kv"
	runtimeVaultNS      = "installation/runtime"
)

type runtimeVault struct {
	t                               *testing.T
	config                          VaultConfig
	policy                          RegistrationPolicy
	repository                      *store.Store
	item                            store.VaultItem
	marker, publicToken             string
	roleOwner                       *vaultgrant.RoleOwner
	roleKey                         ed25519.PrivateKey
	grantKey                        *rsa.PrivateKey
	revoked                         *atomic.Bool
	revokeOnRole                    atomic.Bool
	revokeOnExchange, advanceOnRole atomic.Bool
	wrongRoleContext                atomic.Bool
	wrongRoleSignature              atomic.Bool
	roleCalls, exchangeCalls        atomic.Int32
	loginCalls, readCalls           atomic.Int32
	role                            atomic.Pointer[vaultgrant.RoleRequest]
	grant                           atomic.Pointer[runtimeVaultGrant]
}

type runtimeVaultGrant struct{ JWT, role, policy string }

type runtimeVaultRolePacket struct {
	Version        int                       `json:"version"`
	InstallationID string                    `json:"installationId"`
	AttemptID      string                    `json:"attemptId"`
	Caller         string                    `json:"caller"`
	MetadataHash   string                    `json:"metadataHash"`
	StartedAtMS    string                    `json:"startedAtMs"`
	DeadlineMS     string                    `json:"deadlineMs"`
	ProfileDigest  string                    `json:"profileDigest"`
	Scope          runtimeVaultRoleSelection `json:"scope"`
}

type runtimeVaultRoleSelection struct {
	AccountID       string            `json:"accountId"`
	ProjectID       string            `json:"projectId"`
	ApplicationID   string            `json:"applicationId"`
	EnvironmentID   string            `json:"environmentId"`
	Kind            string            `json:"kind"`
	ResourceID      string            `json:"resourceId"`
	ResourceVersion string            `json:"resourceVersion"`
	RPC             string            `json:"rpc"`
	Purpose         vaultkv.Purpose   `json:"purpose"`
	Operation       vaultkv.Operation `json:"operation"`
	SubjectID       string            `json:"subjectId,omitempty"`
	ClientID        string            `json:"clientId,omitempty"`
	IntentID        string            `json:"intentId,omitempty"`
}

func newRuntimeVault(t *testing.T, database *pgxpool.Config, policy RegistrationPolicy, installation, token string, revoked *atomic.Bool) *runtimeVault {
	t.Helper()
	pool, err := store.OpenRuntimePool(t.Context(), database, runtimeWAL{}, store.ContractAPIRuntime, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	repository, err := store.New(pool, runtimeWAL{})
	if err != nil {
		t.Fatal(err)
	}
	_, metadataKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rolePublic, roleKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	grantKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &runtimeVault{
		t: t, policy: policy, repository: repository,
		publicToken: token, revoked: revoked, roleKey: roleKey, grantKey: grantKey,
		config: VaultConfig{
			InstallationID: installation, ProfileDigest: runtimeVaultHash("installed-vault-profile"),
			TokenTTLSeconds: 5, TokenExplicitMaxTTLSeconds: 5,
			Caller: "spiffe://runtime.test/iori", ExchangeAudience: "runtime-vault-exchange",
			MetadataKey: vaultgrant.SigningKey{Issuer: "runtime-iori", KeyID: "runtime-metadata", Key: metadataKey},
			RoleKey:     vaultgrant.RoleKey{Issuer: "runtime-vault-owner", KeyID: "runtime-role", Key: rolePublic},
			Grant: vaultgrant.GrantVerifierConfig{Issuer: "https://grant.runtime.test", Audience: "runtime-vault-login",
				KeyID: "runtime-grant", PublicKey: &grantKey.PublicKey},
		},
	}
	seed, err := f.publish(t.Context(), "create", 0)
	if err != nil || seed == nil || seed.Item == nil || seed.Item.Version != 1 {
		t.Fatalf("publish runtime Vault Config: %v", err)
	}
	f.item = *seed.Item
	f.marker, err = vaultkv.MarkerName(seed.Nonce)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(f.serveVault))
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	f.config.Transport = vaultkv.Config{
		Endpoint: vaultkv.Endpoint{Origin: server.URL, JWTMount: "jwt/runtime", KVMount: runtimeVaultKV, Namespace: runtimeVaultNS},
		RootCAs:  roots, Timeout: 3 * time.Second,
	}
	roleCertificate := newRuntimeCert(t, x509.ExtKeyUsageServerAuth, runtimeVaultPeer)
	roleCaller := newRuntimeCert(t, x509.ExtKeyUsageClientAuth, f.config.Caller)
	roleServer := httptest.NewUnstartedServer(http.HandlerFunc(f.serveRoleOwner))
	roleServer.TLS = &tls.Config{
		Certificates: []tls.Certificate{roleCertificate}, MinVersion: tls.VersionTLS12,
		ClientCAs: runtimeRoots(roleCaller), ClientAuth: tls.RequireAndVerifyClientCert,
	}
	roleServer.StartTLS()
	t.Cleanup(roleServer.Close)
	f.roleOwner, err = vaultgrant.NewRoleOwner(installation, f.config.Caller, f.config.ProfileDigest, ownerhttp.Config{
		Origin: roleServer.URL, PeerURI: runtimeVaultPeer, ClientCertificate: roleCaller,
		RootCAs: runtimeRoots(roleCertificate), Timeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *runtimeVault) publish(ctx context.Context, action string, expected int64) (*store.VaultIntent, error) {
	address := store.Address{AccountID: runtimeAccount, ProjectID: runtimeProject, ApplicationID: runtimeApp, EnvironmentID: runtimeEnv}
	nonce := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{byte(expected + 1)}, 32))
	intent, err := f.repository.ReserveVaultIntent(ctx, store.VaultIntentRequest{
		Address: address, Kind: "config", ItemID: runtimeVaultItemID, Name: "runtime-config",
		Action: action, ExpectedVersion: expected, OperationID: ids.NewID("ior"), Nonce: nonce,
		RequestID: uuid.NewString(), Key: "runtime-config-" + action, Keys: []string{"SETTING"},
		Actor:       store.Creator{SubjectID: runtimeVaultSubject, SubjectKind: "service_account", ClientID: runtimeVaultClient},
		Fingerprint: store.VaultFingerprint{RuleVersion: 1, KeyID: "fixture", MAC: [32]byte{1}},
		Path: func(id string, version int64, _ string) (string, error) {
			var paths vaultkv.Client
			return paths.Path(vaultkv.Target{AccountID: address.AccountID, ProjectID: address.ProjectID,
				ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID,
				Kind: vaultkv.KindConfig, ResourceID: id, Version: version})
		},
	})
	if err != nil {
		return nil, err
	}
	return f.repository.CommitVaultIntent(ctx, *intent)
}

func (f *runtimeVault) CheckVaultRegistration(_ context.Context, query service.VaultRegistrationQuery) (service.VaultRegistrationQuery, service.VaultRegistrationState, error) {
	want := service.VaultRegistrationQuery{Address: f.item.Address, Kind: f.item.Kind, ItemID: f.item.ID, SourceVersion: f.item.SourceVersion}
	if query != want {
		f.t.Error("Vault service requested a different Config registration")
		return query, "", errors.New("unexpected Config registration")
	}
	return query, service.VaultRegistered, nil
}

func (f *runtimeVault) CheckRegistration(_ context.Context, query vaultgrant.RegistrationQuery) (vaultgrant.RegistrationFact, error) {
	want := vaultgrant.RegistrationQuery{Address: f.item.Address, Object: runtimeVaultObject, SourceVersion: f.item.SourceVersion,
		ModelRevision: f.policy.ModelRevision, ModelDigest: f.policy.ModelDigest}
	if query != want {
		f.t.Error("grant issuer requested a different model registration")
		return vaultgrant.RegistrationFact{}, errors.New("unexpected model registration")
	}
	return vaultgrant.RegistrationFact{Query: query, Registered: true,
		ModelRevision: f.policy.ModelRevision, ModelDigest: f.policy.ModelDigest}, nil
}

func (f *runtimeVault) serveRoleOwner(w http.ResponseWriter, r *http.Request) {
	f.roleCalls.Add(1)
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) != 1 ||
		len(r.TLS.PeerCertificates[0].URIs) != 1 || r.TLS.PeerCertificates[0].URIs[0].String() != f.config.Caller ||
		r.Method != http.MethodPost || r.URL.Path != runtimeVaultRole || r.URL.RawQuery != "" ||
		r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("X-Vault-Token") != "" ||
		r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Cache-Control") != "no-store" {
		f.t.Error("role owner received an unexpected transport or credential")
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
	var packet runtimeVaultRolePacket
	want := runtimeVaultRoleSelection{
		AccountID: runtimeAccount, ProjectID: runtimeProject, ApplicationID: runtimeApp, EnvironmentID: runtimeEnv,
		Kind: "config", ResourceID: runtimeVaultItemID, ResourceVersion: "1", RPC: ioriv1.ConfigService_Get_FullMethodName,
		Purpose: vaultkv.PurposeRead, Operation: vaultkv.OperationDataRead,
	}
	if err != nil || bytes.Contains(raw, []byte(f.publicToken)) || !jwsv1.DecodeCanonical(raw, &packet) ||
		packet.Version != 1 || packet.InstallationID != f.config.InstallationID || packet.Caller != f.config.Caller ||
		packet.ProfileDigest != f.config.ProfileDigest || !jwsv1.ValidJTI(packet.AttemptID) ||
		!strings.HasPrefix(packet.MetadataHash, "sha256:") || len(packet.MetadataHash) != len(runtimeVaultHash("")) || packet.Scope != want {
		f.t.Error("role owner received a different installation, attempt or Config selector")
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	startedMS, startedErr := strconv.ParseInt(packet.StartedAtMS, 10, 64)
	deadlineMS, deadlineErr := strconv.ParseInt(packet.DeadlineMS, 10, 64)
	started, deadline := time.UnixMilli(startedMS), time.UnixMilli(deadlineMS)
	if startedErr != nil || deadlineErr != nil || strconv.FormatInt(startedMS, 10) != packet.StartedAtMS ||
		strconv.FormatInt(deadlineMS, 10) != packet.DeadlineMS || startedMS <= 0 || deadlineMS <= startedMS ||
		deadline.Sub(started) > 3*time.Second {
		f.t.Error("role owner received an invalid attempt window")
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	scope, err := f.configRoleScope(packet.AttemptID, started, deadline)
	if err != nil {
		f.t.Error("could not derive the fixture role for the known Config")
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if f.advanceOnRole.Load() {
		if _, err := f.publish(r.Context(), "update", 1); err != nil {
			f.t.Errorf("advance Config while the role owner answers: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
	}
	request := vaultgrant.RoleRequest{Scope: scope, MetadataHash: packet.MetadataHash, Caller: packet.Caller, StartedAt: started, Deadline: deadline}
	proof, err := f.signRole(request)
	if err != nil {
		f.t.Error("could not sign the fixture role proof")
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	f.role.Store(&request)
	replyHash := packet.MetadataHash
	if f.wrongRoleContext.Load() {
		replyHash = runtimeVaultHash("different attempt's metadata")
	}
	reply, err := runtimeVaultCanonical(map[string]any{
		"version": 1, "attemptId": packet.AttemptID, "metadataHash": replyHash, "roleJws": proof,
	})
	if err != nil {
		f.t.Error("could not encode the fixture role reply")
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if f.revokeOnRole.Load() {
		f.revoked.Store(true)
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(reply)
}

func (f *runtimeVault) configRoleScope(attemptID string, started, deadline time.Time) (vaultgrant.Scope, error) {
	sourceVersion, err := time.Parse(time.RFC3339, f.item.SourceVersion)
	if err != nil {
		return vaultgrant.Scope{}, err
	}
	return vaultgrant.Derive(vaultkv.GrantRequest{
		Access: vaultkv.Access{
			Actor: access.Actor{SubjectID: runtimeVaultSubject, ClientID: runtimeVaultClient, AccountID: runtimeAccount,
				ExpiresAt: deadline.UTC().Truncate(time.Second).Add(time.Minute)},
			RPC: ioriv1.ConfigService_Get_FullMethodName, RegistrationSourceVersion: sourceVersion,
		},
		Target: vaultkv.Target{AccountID: runtimeAccount, ProjectID: runtimeProject, ApplicationID: runtimeApp, EnvironmentID: runtimeEnv,
			Kind: vaultkv.KindConfig, ResourceID: runtimeVaultItemID, Version: 1},
		Path: f.item.Path, Endpoint: f.config.Transport.Endpoint, AttemptID: attemptID, StartedAt: started, Deadline: deadline,
		Purpose: vaultkv.PurposeRead, Operation: vaultkv.OperationDataRead,
	}, vaultgrant.Profile{
		InstallationID: f.config.InstallationID, VaultProfileDigest: f.config.ProfileDigest,
		KVMount: f.config.Transport.KVMount, VaultAudience: f.config.Grant.Audience,
		TokenTTL: f.config.TokenTTLSeconds, TokenExplicitMaxTTL: f.config.TokenExplicitMaxTTLSeconds,
	})
}

func (f *runtimeVault) signRole(request vaultgrant.RoleRequest) (string, error) {
	scope := request.Scope
	now := time.Now()
	claims := map[string]any{
		"sv": 1, "iss": f.config.RoleKey.Issuer, "aud": f.config.ExchangeAudience, "jti": uuid.NewString(),
		"iat": now.Unix(), "nbf": now.Unix(), "exp": request.Deadline.Unix(),
		"installation_id": scope.InstallationID, "caller": request.Caller, "attempt_id": scope.AttemptID,
		"started_at_ms":     strconv.FormatInt(request.StartedAt.UnixMilli(), 10),
		"deadline_ms":       strconv.FormatInt(request.Deadline.UnixMilli(), 10),
		"observed_at_ms":    strconv.FormatInt(now.UnixMilli(), 10),
		"metadata_jws_hash": request.MetadataHash, "role": scope.Role, "policy": scope.Policy,
		"role_digest": scope.RoleDigest, "acl_digest": scope.ACLDigest, "vault_profile_digest": scope.VaultProfileDigest,
		"vault_path": scope.VaultPath,
	}
	key := f.roleKey
	if f.wrongRoleSignature.Load() {
		key = f.config.MetadataKey.Key
	}
	return runtimeVaultJWS("Ed25519", f.config.RoleKey.KeyID, "iori-vault-role+jwt", claims, func(input []byte) ([]byte, error) {
		return ed25519.Sign(key, input), nil
	})
}

func (f *runtimeVault) ExchangeVaultGrant(_ context.Context, original []byte, request access.VaultExchangeRequest) (access.VaultExchangeResponse, error) {
	f.exchangeCalls.Add(1)
	var metadata, role map[string]any
	meta, metaOK := jwsv1.Decode(request.MetadataJWS, "iori-vault-metadata+jwt", &metadata)
	proof, roleOK := jwsv1.Decode(request.RoleJWS, "iori-vault-role+jwt", &role)
	roleRequest := f.role.Load()
	if !metaOK || meta.KeyID != f.config.MetadataKey.KeyID ||
		!ed25519.Verify(f.config.MetadataKey.Key.Public().(ed25519.PublicKey), meta.SigningInput, meta.Signature) ||
		!roleOK || proof.KeyID != f.config.RoleKey.KeyID ||
		!ed25519.Verify(f.config.RoleKey.Key, proof.SigningInput, proof.Signature) || roleRequest == nil ||
		roleRequest.MetadataHash != runtimeVaultHash(request.MetadataJWS) || role["metadata_jws_hash"] != roleRequest.MetadataHash ||
		metadata["attempt_id"] != roleRequest.Scope.AttemptID ||
		metadata["access_token_hash"] != runtimeVaultHash(f.publicToken) ||
		metadata["sub"] != runtimeVaultSubject || metadata["client_id"] != runtimeVaultClient ||
		metadata["authz_object"] != runtimeVaultObject || metadata["relation"] != "v_readconfigvalues" ||
		metadata["rpc"] != ioriv1.ConfigService_Get_FullMethodName ||
		metadata["model_revision"] != f.policy.ModelRevision || metadata["model_digest"] != f.policy.ModelDigest ||
		metadata["registration_source_version"] != f.item.SourceVersion || metadata["version"] != "1" ||
		!bytes.Equal(original, []byte(f.publicToken)) || bytes.Contains(meta.Payload, []byte(f.publicToken)) {
		f.t.Error("exchange received a different actor, signed snapshot or role proof")
		return access.VaultExchangeResponse{}, errors.New("unexpected exchange proof")
	}
	scope := roleRequest.Scope
	issued, expires := time.Now().Unix(), roleRequest.Deadline.Unix()
	claims := map[string]any{
		"sv": 1, "iss": f.config.Grant.Issuer, "aud": f.config.Grant.Audience, "jti": uuid.NewString(),
		"iat": issued, "nbf": issued, "exp": expires,
		"sub": scope.SubjectID, "client_id": scope.ClientID, "installation_id": scope.InstallationID,
		"attempt_id": scope.AttemptID, "rpc": scope.RPC, "authz_object": scope.AuthzObject, "relation": scope.Relation,
		"account_id": scope.AccountID, "project_id": scope.ProjectID, "application_id": scope.ApplicationID,
		"environment_id": scope.EnvironmentID, "kind": scope.Kind, "resource_id": scope.ResourceID,
		"expected_version": scope.ExpectedVersion, "version": scope.Version, "vault_purpose": scope.Purpose,
		"vault_op": scope.Operation, "vault_path": scope.VaultPath, "role": scope.Role, "acl_digest": scope.ACLDigest,
	}
	raw, err := runtimeVaultJWS("RS256", f.config.Grant.KeyID, "iori-vault-grant+jwt", claims, func(input []byte) ([]byte, error) {
		digest := sha256.Sum256(input)
		return rsa.SignPKCS1v15(rand.Reader, f.grantKey, crypto.SHA256, digest[:])
	})
	if err != nil {
		return access.VaultExchangeResponse{}, err
	}
	f.grant.Store(&runtimeVaultGrant{JWT: raw, role: scope.Role, policy: scope.Policy})
	if f.revokeOnExchange.Load() {
		f.revoked.Store(true)
	}
	return access.VaultExchangeResponse{JWT: raw, ExpiresAt: time.Unix(expires, 0)}, nil
}

func runtimeVaultCanonical(value map[string]any) ([]byte, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return jcs.Transform(data)
}

func runtimeVaultJWS(algorithm, kid, proofType string, claims map[string]any, sign func([]byte) ([]byte, error)) (string, error) {
	header, err := runtimeVaultCanonical(map[string]any{"alg": algorithm, "kid": kid, "typ": proofType})
	if err != nil {
		return "", err
	}
	body, err := runtimeVaultCanonical(claims)
	if err != nil {
		return "", err
	}
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(body)
	signature, err := sign([]byte(input))
	if err != nil {
		return "", err
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

func runtimeVaultHash(value string) string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(value)))
}

func (f *runtimeVault) serveVault(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	grant := f.grant.Load()
	if grant != nil && r.TLS != nil && r.Header.Get("X-Vault-Namespace") == runtimeVaultNS &&
		r.Header.Get("Authorization") == "" && r.Header.Get("Cookie") == "" && r.Header.Get("Cache-Control") == "no-store" &&
		r.URL.RawQuery == "" {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == runtimeVaultLogin:
			hits := f.loginCalls.Add(1)
			var login struct{ Role, JWT string }
			if hits == 1 && r.Header.Get("X-Vault-Token") == "" &&
				json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&login) == nil &&
				login.Role == grant.role && login.JWT == grant.JWT {
				_ = json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{
					"client_token": runtimeVaultToken, "token_type": "service", "lease_duration": 5, "num_uses": 1,
					"policies": []string{grant.policy}, "token_policies": []string{grant.policy}, "identity_policies": []string{},
				}})
				return
			}
		case r.Method == http.MethodGet && r.URL.Path == "/v1/"+runtimeVaultKV+"/data/"+f.item.Path:
			hits := f.readCalls.Add(1)
			if hits == 1 && f.loginCalls.Load() == 1 && r.Header.Get("X-Vault-Token") == runtimeVaultToken &&
				r.Header.Get("X-Vault-Forward") == "" {
				_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
					"data":     map[string]string{"SETTING": runtimeVaultValue, f.marker: "1"},
					"metadata": map[string]any{"version": 1, "destroyed": false, "deletion_time": ""},
				}})
				return
			}
		}
	}
	f.t.Errorf("Vault received an unexpected %s request", r.Method)
	w.WriteHeader(http.StatusBadRequest)
	_, _ = w.Write([]byte(`{"errors":["unexpected Vault request"]}`))
}

func (f *runtimeVault) requireConfigValues(t *testing.T, public *http.Client, origin string) {
	t.Helper()
	path := origin + "/iori/v1/configs/" + runtimeVaultItemID + "?includeValues=true"
	read := func() (int, []byte) { return runtimeRefRequest(t, public, http.MethodGet, path, f.publicToken, "", "") }
	code, body := read()
	var result ioriv1.GetConfigResponse
	if code != http.StatusOK || protojson.Unmarshal(body, &result) != nil ||
		result.GetConfig().GetId() != runtimeVaultItemID || result.GetConfig().GetVersion() != 1 ||
		!maps.Equal(result.GetValues(), map[string]string{"SETTING": runtimeVaultValue}) {
		t.Fatalf("scoped public Config read returned HTTP %d and an unexpected response", code)
	}
	if f.roleCalls.Load() != 1 || f.exchangeCalls.Load() != 1 || f.loginCalls.Load() != 1 || f.readCalls.Load() != 1 {
		t.Fatal("Config read did not make one role read-back, exchange, Vault login and KV read")
	}

	requireDenied := func(code, want int, body []byte, reason string) {
		t.Helper()
		if code != want || !strings.Contains(string(body), reason) || bytes.Contains(body, []byte(runtimeVaultValue)) ||
			f.loginCalls.Load() != 1 || f.readCalls.Load() != 1 {
			t.Fatalf("expected %s without a Vault request or values, got HTTP %d", reason, code)
		}
	}
	f.wrongRoleContext.Store(true)
	code, body = read()
	f.wrongRoleContext.Store(false)
	requireDenied(code, http.StatusServiceUnavailable, body, "DEPENDENCY_UNAVAILABLE")
	if f.roleCalls.Load() != 2 || f.exchangeCalls.Load() != 1 {
		t.Fatal("reply from a different role context did not stop the exchange")
	}

	f.wrongRoleSignature.Store(true)
	code, body = read()
	f.wrongRoleSignature.Store(false)
	requireDenied(code, http.StatusServiceUnavailable, body, "DEPENDENCY_UNAVAILABLE")
	if f.roleCalls.Load() != 3 || f.exchangeCalls.Load() != 1 {
		t.Fatal("role proof signed by a different key did not stop the exchange")
	}

	defer f.revoked.Store(false)
	f.revokeOnRole.Store(true)
	code, body = read()
	requireDenied(code, http.StatusUnauthorized, body, "AUTHN_REQUIRED")
	if f.roleCalls.Load() != 4 || f.exchangeCalls.Load() != 1 || !f.revoked.Load() {
		t.Fatal("credential revoked during role read-back reached exchange")
	}
	f.revokeOnRole.Store(false)
	f.revoked.Store(false)

	f.revokeOnExchange.Store(true)
	code, body = read()
	requireDenied(code, http.StatusUnauthorized, body, "AUTHN_REQUIRED")
	if f.roleCalls.Load() != 5 || f.exchangeCalls.Load() != 2 || !f.revoked.Load() {
		t.Fatal("credential was not revoked after the second grant exchange")
	}
	f.revokeOnExchange.Store(false)
	f.revoked.Store(false)

	f.advanceOnRole.Store(true)
	code, body = read()
	requireDenied(code, http.StatusServiceUnavailable, body, "DEPENDENCY_UNAVAILABLE")
	head, err := f.repository.ReadVaultGrantItem(t.Context(), f.item.Address, f.item.Kind, f.item.ID, 0)
	if err != nil || head == nil || head.Version != 2 || f.roleCalls.Load() != 6 || f.exchangeCalls.Load() != 2 {
		t.Fatalf("Config head did not change during role read-back, or the stale scope reached exchange: %v", err)
	}
}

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
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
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

	"github.com/PRO-Robotech/iori/internal/jwsv1"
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
	roleKey                         ed25519.PrivateKey
	grantKey                        *rsa.PrivateKey
	revoked                         *atomic.Bool
	revokeOnExchange, advanceOnRole atomic.Bool
	roleCalls, exchangeCalls        atomic.Int32
	loginCalls, readCalls           atomic.Int32
	role                            atomic.Pointer[vaultgrant.RoleRequest]
	grant                           atomic.Pointer[runtimeVaultGrant]
}

type runtimeVaultGrant struct{ JWT, role, policy string }

func newRuntimeVault(t *testing.T, database *pgxpool.Config, policy RegistrationPolicy, installation, token string, revoked *atomic.Bool) *runtimeVault {
	t.Helper()
	pool, err := store.OpenRuntimePool(t.Context(), database)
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

func (f *runtimeVault) ReadBackRole(ctx context.Context, request vaultgrant.RoleRequest) (string, error) {
	f.roleCalls.Add(1)
	scope := request.Scope
	wantAuth := []vaultgrant.Authorization{
		{Object: runtimeVaultObject, Relation: "v_readconfig"},
		{Object: runtimeVaultObject, Relation: "v_readconfigvalues"},
	}
	if request.Caller != f.config.Caller || scope.InstallationID != f.config.InstallationID ||
		scope.SubjectID != runtimeVaultSubject || scope.ClientID != runtimeVaultClient ||
		scope.AccountID != runtimeAccount || scope.ProjectID != runtimeProject || scope.ApplicationID != runtimeApp ||
		scope.EnvironmentID != runtimeEnv || scope.Kind != "config" || scope.ResourceID != runtimeVaultItemID ||
		scope.Version != "1" || scope.ExpectedVersion != "0" || scope.RegistrationSourceVersion != f.item.SourceVersion ||
		scope.VaultPath != f.item.Path || scope.RPC != ioriv1.ConfigService_Get_FullMethodName ||
		scope.Purpose != vaultkv.PurposeRead || scope.Operation != vaultkv.OperationDataRead ||
		!slices.Equal(scope.Authorizations, wantAuth) || !jwsv1.ValidJTI(scope.AttemptID) {
		f.t.Error("role owner received a different original actor or Config scope")
		return "", errors.New("unexpected role scope")
	}
	if f.advanceOnRole.Load() {
		if _, err := f.publish(ctx, "update", 1); err != nil {
			f.t.Errorf("advance Config while the role owner answers: %v", err)
			return "", err
		}
	}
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
	f.role.Store(&request)
	return runtimeVaultJWS("Ed25519", f.config.RoleKey.KeyID, "iori-vault-role+jwt", claims, func(input []byte) ([]byte, error) {
		return ed25519.Sign(f.roleKey, input), nil
	})
}

func (f *runtimeVault) ExchangeVaultGrant(_ context.Context, request vaultgrant.ExchangeRequest) (vaultgrant.ExchangeResponse, error) {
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
		metadata["model_revision"] != f.policy.ModelRevision || metadata["model_digest"] != f.policy.ModelDigest ||
		metadata["registration_source_version"] != f.item.SourceVersion || metadata["version"] != "1" ||
		request.Actor.SubjectID != runtimeVaultSubject || request.Actor.ClientID != runtimeVaultClient ||
		request.Actor.AccountID != runtimeAccount || bytes.Contains(meta.Payload, []byte(f.publicToken)) {
		f.t.Error("exchange received a different actor, signed snapshot or role proof")
		return vaultgrant.ExchangeResponse{}, errors.New("unexpected exchange proof")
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
		return vaultgrant.ExchangeResponse{}, err
	}
	f.grant.Store(&runtimeVaultGrant{JWT: raw, role: scope.Role, policy: scope.Policy})
	if f.revokeOnExchange.Load() {
		f.revoked.Store(true)
	}
	return vaultgrant.ExchangeResponse{JWT: raw, ExpiresAt: time.Unix(expires, 0)}, nil
}

func runtimeVaultJWS(algorithm, kid, proofType string, claims map[string]any, sign func([]byte) ([]byte, error)) (string, error) {
	segment := func(value map[string]any) (string, error) {
		data, err := json.Marshal(value)
		if err != nil {
			return "", err
		}
		canonical, err := jcs.Transform(data)
		return base64.RawURLEncoding.EncodeToString(canonical), err
	}
	header, err := segment(map[string]any{"alg": algorithm, "kid": kid, "typ": proofType})
	if err != nil {
		return "", err
	}
	body, err := segment(claims)
	if err != nil {
		return "", err
	}
	input := header + "." + body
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
				r.Header.Get("X-Vault-Forward") == "active-node" {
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
	defer f.revoked.Store(false)
	f.revokeOnExchange.Store(true)
	code, body = read()
	requireDenied(code, http.StatusUnauthorized, body, "AUTHN_REQUIRED")
	if f.roleCalls.Load() != 2 || f.exchangeCalls.Load() != 2 || !f.revoked.Load() {
		t.Fatal("credential was not revoked after the second grant exchange")
	}
	f.revokeOnExchange.Store(false)
	f.revoked.Store(false)

	f.advanceOnRole.Store(true)
	code, body = read()
	requireDenied(code, http.StatusServiceUnavailable, body, "DEPENDENCY_UNAVAILABLE")
	head, err := f.repository.ReadVaultGrantItem(t.Context(), f.item.Address, f.item.Kind, f.item.ID, 0)
	if err != nil || head == nil || head.Version != 2 || f.roleCalls.Load() != 3 || f.exchangeCalls.Load() != 2 {
		t.Fatalf("Config head did not change during role read-back, or the stale scope reached exchange: %v", err)
	}
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	issuerTestBearer       = "fixture-private-original-access-credential"
	issuerTestValue        = "fixture-private-value"
	issuerTestToken        = "fixture-vault-service-token"
	issuerTestJWT          = "/v1/auth/jwt/iori/login"
	issuerTestNS           = "installation/iori"
	issuerTestMeta         = `{"version":1,"destroyed":false,"deletion_time":""}`
	projectionTestRevision = "71"
)

type issuerFixture struct {
	t         *testing.T
	issuer    *Issuer
	config    IssuerConfig
	request   vaultkv.GrantRequest
	scope     Scope
	address   store.Address
	item      store.VaultItem
	pending   store.VaultGrantIntent
	roleKey   SigningKey
	grantKey  *rsa.PrivateKey
	nonce     string
	marker    string
	calls     []string
	roleInput RoleRequest
	issuedJWT chan string
	actorErr  error
	itemErr   error

	exchangeErr error
	original    string

	changeModel    func(*RegistrationFact)
	changeRole     func(*roleClaims)
	changeGrant    func(*grantClaims)
	onRole         func()
	onOriginal     func()
	onExchange     func()
	onActorRecheck func()
	breakRole      bool
}

func newIssuerFixture(t *testing.T, write bool) *issuerFixture {
	t.Helper()
	return newIssuerFixtureForMode(t, write, "")
}

func newIssuerFixtureForMode(t *testing.T, write bool, mode vaultkv.AuthMode) *issuerFixture {
	t.Helper()
	profile, req := scopeFixture(t)
	req.Endpoint = vaultkv.Endpoint{Origin: "https://vault.example", JWTMount: "jwt/iori", KVMount: profile.KVMount, Namespace: issuerTestNS}
	profile.AuthMode, req.Endpoint.AuthMode = mode, mode
	if mode == vaultkv.AuthKanameJWT {
		req.Endpoint.JWTMount = ""
		profile.TokenTTL, profile.TokenExplicitMaxTTL = 0, 0
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	req.StartedAt, req.Deadline = now, now.Add(3*time.Second)
	req.Access.Actor.AccountID = req.Target.AccountID
	req.Access.Actor.ExpiresAt = now.Truncate(time.Second).Add(time.Hour)
	nonce := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32))
	marker, err := vaultkv.MarkerName(nonce)
	if err != nil {
		t.Fatal(err)
	}
	if write {
		req.Access.RPC, req.Access.IntentID, req.Access.ExpectedVersion = ioriv1.ConfigService_Update_FullMethodName, scopeTestOp, 4
		req.Purpose, req.Operation, req.MarkerDigest = vaultkv.PurposeWrite, vaultkv.OperationCASCreate, issuerTestDigest(marker)
	}
	scope, err := Derive(req, profile)
	if err != nil {
		t.Fatal(err)
	}
	metaKey := SigningKey{Issuer: "iori-metadata", KeyID: "metadata-v1", Key: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))}
	roleKey := SigningKey{Issuer: "vault-role-owner", KeyID: "role-v1", Key: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize))}
	grantKey := testGrantKey(t)
	verifier, err := NewGrantVerifier(GrantVerifierConfig{
		Issuer: testGrantIssuer, Audience: profile.VaultAudience, KeyID: testGrantKID, PublicKey: &grantKey.PublicKey, AuthMode: mode,
	})
	if err != nil {
		t.Fatal(err)
	}
	address := store.Address{AccountID: req.Target.AccountID, ProjectID: req.Target.ProjectID,
		ApplicationID: req.Target.ApplicationID, EnvironmentID: req.Target.EnvironmentID}
	f := &issuerFixture{
		t: t, request: req, scope: scope, address: address, roleKey: roleKey, grantKey: grantKey,
		nonce: nonce, marker: marker, issuedJWT: make(chan string, 1), original: issuerTestBearer,
		config: IssuerConfig{
			Profile: profile, Endpoint: req.Endpoint, Caller: "spiffe://test.example/iori", Audience: "kaname:exchange-vault-grant",
			ModelRevision: "42", ModelDigest: "sha256:" + strings.Repeat("a", 64),
			MetadataKey: metaKey, RoleKey: RoleKey{Issuer: roleKey.Issuer, KeyID: roleKey.KeyID, Key: roleKey.Key.Public().(ed25519.PublicKey)},
		},
		item: store.VaultItem{Address: address, ID: req.Target.ResourceID, Kind: string(req.Target.Kind), Path: req.Path,
			Version: req.Target.Version, SourceVersion: req.Access.RegistrationSourceVersion.Format(time.RFC3339)},
	}
	if write {
		f.pending = store.VaultGrantIntent{
			State: store.VaultIntentPending, RegistrationSourceVersion: scope.RegistrationSourceVersion,
			Pending: &store.VaultIntent{
				Address: address, Kind: scope.Kind, Action: "update", State: store.VaultIntentPending,
				ItemID: scope.ResourceID, ID: req.Access.IntentID, Path: req.Path, Nonce: nonce,
				Version: req.Target.Version, ExpectedVersion: req.Access.ExpectedVersion, OwnerAccountID: address.AccountID,
				Actor: store.Creator{SubjectID: req.Access.Actor.SubjectID, SubjectKind: "user", ClientID: req.Access.Actor.ClientID},
			},
		}
	}
	f.issuer, err = NewIssuer(f.config, f, f, f, f, verifier)
	if err != nil {
		t.Fatal(err)
	}
	f.issuer.now = func() time.Time { return now }
	return f
}

func (f *issuerFixture) CredentialDigest(_ context.Context, actor access.Actor) ([sha256.Size]byte, error) {
	f.calls = append(f.calls, "actor")
	if actor != f.request.Access.Actor {
		f.t.Fatal("actor authority got a different request actor")
	}
	if f.onActorRecheck != nil && slices.Contains(f.calls, "exchange") {
		f.onActorRecheck()
	}
	return sha256.Sum256([]byte(issuerTestBearer)), f.actorErr
}

func (f *issuerFixture) ExchangeVaultGrant(ctx context.Context, actor access.Actor, digest [sha256.Size]byte,
	req access.VaultExchangeRequest, preflight func(context.Context) error,
) (access.VaultExchangeResponse, error) {
	f.calls = append(f.calls, "original")
	if actor != f.request.Access.Actor {
		f.t.Fatal("original credential requested for a different actor")
	}
	if f.actorErr != nil {
		return access.VaultExchangeResponse{}, f.actorErr
	}
	if sha256.Sum256([]byte(f.original)) != digest {
		return access.VaultExchangeResponse{}, access.ErrUnauthenticated
	}
	if f.onOriginal != nil {
		f.onOriginal()
	}
	if err := preflight(ctx); err != nil {
		return access.VaultExchangeResponse{}, err
	}
	return f.exchange(req)
}

func (f *issuerFixture) CheckRegistration(_ context.Context, query RegistrationQuery) (RegistrationFact, error) {
	f.calls = append(f.calls, "model")
	want := RegistrationQuery{Address: f.address, Object: f.scope.AuthzObject, SourceVersion: f.scope.RegistrationSourceVersion,
		ModelRevision: f.config.ModelRevision, ModelDigest: f.config.ModelDigest}
	if query != want {
		f.t.Fatal("registration lookup used a different object or source version")
	}
	fact := RegistrationFact{Query: query, Registered: true, ModelRevision: f.config.ModelRevision, ModelDigest: f.config.ModelDigest}
	if f.changeModel != nil {
		f.changeModel(&fact)
	}
	return fact, nil
}

func (f *issuerFixture) ReadVaultGrantIntent(_ context.Context, address store.Address, kind, id, intent string) (store.VaultGrantIntent, error) {
	f.calls = append(f.calls, "intent")
	if address != f.address || kind != f.scope.Kind || id != f.scope.ResourceID || intent != f.scope.IntentID || intent == "" {
		f.t.Fatal("intent lookup used a different reserved object")
	}
	return f.pending, f.itemErr
}

func (f *issuerFixture) ReadVaultGrantItem(_ context.Context, address store.Address, kind, id string, version int64) (*store.VaultItem, error) {
	f.calls = append(f.calls, "item")
	if address != f.address || kind != f.scope.Kind || id != f.scope.ResourceID || version != 0 {
		f.t.Fatal("Config.Get grant did not check the current exact item head")
	}
	return &f.item, f.itemErr
}

func (f *issuerFixture) ReadBackRole(_ context.Context, request RoleRequest) (string, error) {
	f.calls = append(f.calls, "role")
	want := f.scope
	want.AttemptID = request.Scope.AttemptID // The real Vault client generates this value per call.
	if !reflect.DeepEqual(request.Scope, want) || !jwsv1.ValidJTI(want.AttemptID) ||
		request.AuthMode != f.config.Profile.AuthMode || request.Caller != f.config.Caller ||
		request.Deadline.Sub(request.StartedAt) > 3*time.Second {
		f.t.Fatal("role owner got a different scope or invalid attempt")
	}
	f.roleInput = request
	if f.onRole != nil {
		f.onRole()
	}
	now := f.issuer.now()
	claims := roleClaims{
		evidenceClaims: evidenceClaims{
			SV: 1, Issuer: f.roleKey.Issuer, Audience: f.config.Audience, JTI: testGrantRoleJTI,
			IssuedAt: now.Unix(), NotBefore: now.Unix(), ExpiresAt: request.Deadline.Unix(),
			InstallationID: want.InstallationID, Caller: request.Caller, AttemptID: want.AttemptID,
			StartedAtMS: strconv.FormatInt(request.StartedAt.UnixMilli(), 10), DeadlineMS: strconv.FormatInt(request.Deadline.UnixMilli(), 10),
		},
		MetadataHash: request.MetadataHash, Role: want.Role, Policy: want.Policy, RoleDigest: want.RoleDigest,
		ACLDigest: want.ACLDigest, VaultProfileDigest: want.VaultProfileDigest,
		VaultPath: want.VaultPath, ObservedAtMS: strconv.FormatInt(now.UnixMilli(), 10),
	}
	if request.AuthMode == vaultkv.AuthKanameJWT {
		claims.SV, claims.ProjectionRevision, claims.ProjectionDigest = 2, projectionTestRevision, issuerTestDigest("applied projection")
	}
	if f.changeRole != nil {
		f.changeRole(&claims)
	}
	raw, err := signEd25519(f.roleKey, roleProofType(request.AuthMode), claims)
	if err != nil || !f.breakRole {
		return raw, err
	}
	parts := strings.Split(raw, ".")
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		f.t.Fatal(err)
	}
	signature[0] ^= 1
	parts[2] = base64.RawURLEncoding.EncodeToString(signature)
	return strings.Join(parts, "."), nil
}

func (f *issuerFixture) exchange(req access.VaultExchangeRequest) (access.VaultExchangeResponse, error) {
	f.calls = append(f.calls, "exchange")
	var meta metadataClaims
	mode := f.config.Profile.AuthMode
	metaType, metaVersion := metadataType, 1
	if mode == vaultkv.AuthKanameJWT {
		metaType, metaVersion = directMetadataType, 2
	}
	metadata, ok := jwsv1.Decode(req.MetadataJWS, metaType, &meta)
	if !ok || metadata.KeyID != f.config.MetadataKey.KeyID ||
		!ed25519.Verify(f.config.MetadataKey.Key.Public().(ed25519.PublicKey), metadata.SigningInput, metadata.Signature) {
		f.t.Fatal("exchange did not receive signed canonical Iori metadata")
	}
	var role roleClaims
	proof, ok := jwsv1.Decode(req.RoleJWS, roleProofType(mode), &role)
	if !ok || proof.KeyID != f.roleKey.KeyID || !ed25519.Verify(f.config.RoleKey.Key, proof.SigningInput, proof.Signature) {
		f.t.Fatal("exchange did not receive the owner's signed canonical proof")
	}
	scope := f.roleInput.Scope
	want := metadataClaims{
		evidenceClaims: evidenceClaims{
			SV: metaVersion, Issuer: f.config.MetadataKey.Issuer, Audience: f.config.Audience, JTI: meta.JTI,
			IssuedAt: meta.IssuedAt, NotBefore: meta.IssuedAt, ExpiresAt: f.roleInput.Deadline.Unix(),
			InstallationID: scope.InstallationID, Caller: f.config.Caller, AttemptID: scope.AttemptID,
			StartedAtMS: strconv.FormatInt(f.roleInput.StartedAt.UnixMilli(), 10), DeadlineMS: strconv.FormatInt(f.roleInput.Deadline.UnixMilli(), 10),
		},
		SubjectID: scope.SubjectID, ClientID: scope.ClientID, AccessTokenHash: issuerTestDigest(issuerTestBearer),
		RPC: scope.RPC, AuthzObject: scope.AuthzObject, Relation: scope.Relation, AccountID: scope.AccountID,
		ProjectID: scope.ProjectID, ApplicationID: scope.ApplicationID, EnvironmentID: scope.EnvironmentID,
		Kind: scope.Kind, ResourceID: scope.ResourceID, RegistrationSourceVersion: scope.RegistrationSourceVersion,
		ModelRevision: f.config.ModelRevision, ModelDigest: f.config.ModelDigest, Purpose: scope.Purpose,
		Operation: scope.Operation, ExpectedVersion: scope.ExpectedVersion, Version: scope.Version,
		IntentID: scope.IntentID, OperationID: scope.OperationID, MarkerDigest: scope.MarkerDigest,
	}
	if meta != want || !jwsv1.ValidJTI(meta.JTI) || meta.JTI == scope.AttemptID || meta.JTI == role.JTI ||
		meta.IssuedAt < f.roleInput.StartedAt.Unix() || meta.IssuedAt > f.issuer.now().Unix() ||
		role.MetadataHash != issuerTestDigest(req.MetadataJWS) || role.MetadataHash != f.roleInput.MetadataHash ||
		role.AttemptID != meta.AttemptID || role.Role != scope.Role || role.VaultPath != scope.VaultPath {
		f.t.Fatal("exchange inputs did not attest the exact credential, snapshot, role or attempt")
	}
	for _, material := range [][]byte{metadata.Payload, proof.Payload} {
		if bytes.Contains(material, []byte(issuerTestBearer)) || bytes.Contains(material, []byte(issuerTestValue)) {
			f.t.Fatal("owner proof disclosed raw credential or Vault values")
		}
	}
	if f.onExchange != nil {
		f.onExchange()
	}
	if f.exchangeErr != nil {
		return access.VaultExchangeResponse{}, f.exchangeErr
	}
	issued := f.issuer.now().Unix()
	claims := grantClaims{
		SchemaVersion: 1, Issuer: testGrantIssuer, Audience: scope.VaultAudience, JTI: testGrantJTI,
		IssuedAt: issued, NotBefore: issued, Expiration: min(meta.ExpiresAt, role.ExpiresAt),
		grantBinding: grantBinding{
			SubjectID: scope.SubjectID, ClientID: scope.ClientID, InstallationID: scope.InstallationID, AttemptID: scope.AttemptID,
			RPC: scope.RPC, AuthzObject: scope.AuthzObject, Relation: scope.Relation, AccountID: scope.AccountID,
			ProjectID: scope.ProjectID, ApplicationID: scope.ApplicationID, EnvironmentID: scope.EnvironmentID,
			Kind: scope.Kind, ResourceID: scope.ResourceID, ExpectedVersion: scope.ExpectedVersion, Version: scope.Version,
			Purpose: scope.Purpose, Operation: scope.Operation, VaultPath: scope.VaultPath, Role: scope.Role, ACLDigest: scope.ACLDigest,
			IntentID: scope.IntentID, OperationID: scope.OperationID, MarkerDigest: scope.MarkerDigest,
		},
	}
	if f.changeGrant != nil {
		f.changeGrant(&claims)
	}
	header := grantHeader{Algorithm: "RS256", KeyID: testGrantKID, Type: grantJWTType}
	var payload any = claims
	if mode == vaultkv.AuthKanameJWT {
		header.Type = accessTokenType
		claims.SchemaVersion, claims.JTI = 2, ids.NewID("tok")
		detail, ok := directPathAccess(scope)
		if !ok {
			f.t.Fatal("could not derive the fixture's direct constraint")
		}
		payload = directGrantClaims{
			grantClaims: claims, Audience: []string{scope.VaultAudience}, AuthorizationDetails: []pathAccess{detail},
			ProjectionRevision: role.ProjectionRevision, ProjectionDigest: role.ProjectionDigest,
		}
	}
	raw := signGrantTest(f.t, f.grantKey, canonicalGrantTestJSON(f.t, header), canonicalGrantTestJSON(f.t, payload))
	f.issuedJWT <- raw
	return access.VaultExchangeResponse{JWT: raw, ExpiresAt: time.Unix(claims.Expiration, 0)}, nil
}

func issuerTestDigest(value string) string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(value)))
}

func (f *issuerFixture) vault(handler http.HandlerFunc, changeEndpoint func(*vaultkv.Endpoint)) *vaultkv.Client {
	f.t.Helper()
	server := httptest.NewTLSServer(handler)
	f.t.Cleanup(server.Close)
	f.config.Endpoint.Origin = server.URL
	issuer, err := NewIssuer(f.config, f, f, f, f.issuer.roles, f.issuer.grants)
	if err != nil {
		f.t.Fatal(err)
	}
	f.issuer = issuer
	endpoint := f.config.Endpoint
	if changeEndpoint != nil {
		changeEndpoint(&endpoint)
	}
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client, err := vaultkv.New(vaultkv.Config{
		Endpoint: endpoint, Timeout: 3 * time.Second, RootCAs: roots,
	}, issuer)
	if err != nil {
		f.t.Fatal(err)
	}
	return client
}

func TestIssuerRunsExactGrantThroughVaultTLS(t *testing.T) {
	for _, write := range []bool{false, true} {
		name, snapshot := "current config read", "item"
		if write {
			name, snapshot = "reserved config write", "intent"
		}
		t.Run(name, func(t *testing.T) {
			f := newIssuerFixture(t, write)
			var vaultCalls atomic.Int32
			client := f.vault(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				call := vaultCalls.Add(1)
				if r.TLS == nil || r.URL.RawQuery != "" || r.Header.Get("X-Vault-Namespace") != issuerTestNS ||
					r.Header.Get("Authorization") != "" || r.Header.Get("Cache-Control") != "no-store" {
					t.Error("Vault request skipped HTTPS or escaped the installed namespace")
				}
				switch call {
				case 1:
					f.expectVaultLogin(w, r)
				case 2:
					f.expectVaultData(w, r, write)
				default:
					t.Error("unexpected retry or additional Vault call")
				}
			}, nil)
			if write {
				if err := client.Write(t.Context(), f.request.Access, f.request.Target, f.nonce, map[string]string{"value": issuerTestValue}); err != nil {
					t.Fatalf("write through the verified grant: %v", err)
				}
			} else {
				values, err := client.Read(t.Context(), f.request.Access, f.request.Target)
				if err != nil || len(values) != 1 || values["value"] != issuerTestValue {
					t.Fatalf("read through the verified grant: %v", err)
				}
			}
			want := []string{"actor", "model", snapshot, "role", "original", snapshot, "exchange", "actor", snapshot}
			if !slices.Equal(f.calls, want) || vaultCalls.Load() != 2 {
				t.Fatalf("unexpected boundary call sequence: %v, Vault calls %d", f.calls, vaultCalls.Load())
			}
		})
	}
}

func TestIssuerPresentsKanameJWTDirectlyThroughVaultTLS(t *testing.T) {
	for _, write := range []bool{false, true} {
		name := "published read"
		if write {
			name = "reserved CAS write"
		}
		t.Run(name, func(t *testing.T) {
			f := newIssuerFixtureForMode(t, write, vaultkv.AuthKanameJWT)
			var calls atomic.Int32
			client := f.vault(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				var jwt string
				select {
				case jwt = <-f.issuedJWT:
				default:
					t.Error("Vault request started before Kaname issued a grant")
				}
				if jwt == "" || r.Header.Get("X-Vault-Token") != jwt || r.URL.Path == issuerTestJWT ||
					r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || r.Header.Get("X-Vault-Namespace") != issuerTestNS {
					t.Error("Vault did not receive the exact Kaname grant over the pinned direct route")
				}
				expectedQuery := "version=1"
				if write {
					expectedQuery = ""
				}
				if r.URL.RawQuery != expectedQuery {
					t.Error("Vault request used a different physical version")
				}
				w.Header().Set("Content-Type", "application/json")
				f.expectVaultDataWithToken(w, r, write, jwt)
			}, nil)
			if write {
				if err := client.Write(t.Context(), f.request.Access, f.request.Target, f.nonce, map[string]string{"value": issuerTestValue}); err != nil {
					t.Fatalf("direct CAS write: %v", err)
				}
			} else {
				values, err := client.Read(t.Context(), f.request.Access, f.request.Target)
				if err != nil || len(values) != 1 || values["value"] != issuerTestValue {
					t.Fatalf("direct read: %v", err)
				}
			}
			if calls.Load() != 1 {
				t.Fatalf("direct mode performed %d Vault calls, want 1", calls.Load())
			}
		})
	}
}

func TestDirectIssuerRejectsMissingProjectionBeforeExchange(t *testing.T) {
	f := newIssuerFixtureForMode(t, false, vaultkv.AuthKanameJWT)
	f.changeRole = func(claims *roleClaims) { claims.ProjectionRevision = "" }
	_, err := f.issuer.Issue(t.Context(), f.request)
	if err != vaultkv.ErrUnavailable || slices.Contains(f.calls, "exchange") {
		t.Fatalf("projection-free proof reached the exchange: %v, calls %v", err, f.calls)
	}
}

func (f *issuerFixture) expectVaultLogin(w http.ResponseWriter, r *http.Request) {
	var form struct {
		Role string `json:"role"`
		JWT  string `json:"jwt"`
	}
	var issued string
	select {
	case issued = <-f.issuedJWT:
	default:
		f.t.Error("Vault login started before exchange produced a grant")
	}
	if r.Method != http.MethodPost || r.URL.Path != issuerTestJWT || r.Header.Get("X-Vault-Token") != "" ||
		json.NewDecoder(r.Body).Decode(&form) != nil || form.Role != f.scope.Role || form.JWT == "" || form.JWT != issued {
		f.t.Error("Vault login did not use the exact verified grant and role")
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{
		"client_token": issuerTestToken, "token_type": "service", "lease_duration": 5, "num_uses": 1,
		"policies": []string{f.scope.Policy}, "token_policies": []string{f.scope.Policy}, "identity_policies": []string{},
	}})
}

func (f *issuerFixture) expectVaultData(w http.ResponseWriter, r *http.Request, write bool) {
	f.expectVaultDataWithToken(w, r, write, issuerTestToken)
}

func (f *issuerFixture) expectVaultDataWithToken(w http.ResponseWriter, r *http.Request, write bool, token string) {
	if r.URL.Path != "/v1/"+f.config.Profile.KVMount+"/data/"+f.request.Path || r.Header.Get("X-Vault-Token") != token {
		f.t.Error("Vault data call left the exact path or omitted its granted token")
	}
	if write {
		var document struct {
			Options struct {
				CAS *int `json:"cas"`
			} `json:"options"`
			Data map[string]string `json:"data"`
		}
		if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&document) != nil ||
			document.Options.CAS == nil || *document.Options.CAS != 0 || len(document.Data) != 2 ||
			document.Data["value"] != issuerTestValue || document.Data[f.marker] != "1" {
			f.t.Error("Vault write did not send the reserved CAS document")
		}
		_, _ = io.WriteString(w, `{"data":`+issuerTestMeta+`}`)
		return
	}
	if r.Method != http.MethodGet || r.Header.Get("X-Vault-Forward") != "" {
		f.t.Error("Vault value read used an unexpected method or forwarding header")
	}
	_, _ = io.WriteString(w, `{"data":{"metadata":`+issuerTestMeta+`,"data":{"value":"`+issuerTestValue+`","`+f.marker+`":"1"}}}`)
}

func TestIssuerStopsAtFirstRejectedBoundary(t *testing.T) {
	for _, test := range []struct {
		name  string
		write bool
		setup func(*issuerFixture)
		calls []string
		err   error
	}{
		{
			name: "expired original", setup: func(f *issuerFixture) {
				f.request.Access.Actor.ExpiresAt = f.request.StartedAt.Truncate(time.Second)
			},
		},
		{
			name: "credential rejected", setup: func(f *issuerFixture) { f.actorErr = access.ErrUnauthenticated },
			calls: []string{"actor"}, err: access.ErrUnauthenticated,
		},
		{
			name: "wrong model", setup: func(f *issuerFixture) {
				f.changeModel = func(fact *RegistrationFact) { fact.ModelDigest = "sha256:" + strings.Repeat("d", 64) }
			},
			calls: []string{"actor", "model"},
		},
		{
			name: "inactive registration", setup: func(f *issuerFixture) {
				f.changeModel = func(fact *RegistrationFact) { fact.Registered = false }
			},
			calls: []string{"actor", "model"}, err: vaultkv.ErrPermissionDenied,
		},
		{
			name: "stale Config head", setup: func(f *issuerFixture) { f.item.Version++ },
			calls: []string{"actor", "model", "item"},
		},
		{
			name: "terminal intent", write: true, setup: func(f *issuerFixture) { f.pending.State = store.VaultIntentClosed },
			calls: []string{"actor", "model", "intent"},
		},
		{
			name: "wrong reserved marker", write: true, setup: func(f *issuerFixture) {
				f.pending.Pending.Nonce = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{4}, 32))
			},
			calls: []string{"actor", "model", "intent"},
		},
		{
			name: "tampered role signature", setup: func(f *issuerFixture) { f.breakRole = true },
			calls: []string{"actor", "model", "item", "role"},
		},
		{
			name: "role for another attempt", setup: func(f *issuerFixture) {
				f.changeRole = func(c *roleClaims) { c.AttemptID = testGrantAttemptID }
			},
			calls: []string{"actor", "model", "item", "role"},
		},
		{
			name: "role hash from another proof", setup: func(f *issuerFixture) {
				f.changeRole = func(c *roleClaims) { c.MetadataHash = issuerTestDigest("another-metadata-jws") }
			},
			calls: []string{"actor", "model", "item", "role"},
		},
		{
			name: "role read-back in the future", setup: func(f *issuerFixture) {
				f.changeRole = func(c *roleClaims) {
					c.ObservedAtMS = strconv.FormatInt(f.issuer.now().Add(time.Millisecond).UnixMilli(), 10)
				}
			},
			calls: []string{"actor", "model", "item", "role"},
		},
		{
			name: "Config head changed during role read-back", setup: func(f *issuerFixture) {
				f.onRole = func() { f.item.Version++ }
			},
			calls: []string{"actor", "model", "item", "role", "original", "item"},
		},
		{
			name: "intent closed during role read-back", write: true, setup: func(f *issuerFixture) {
				f.onRole = func() { f.pending.State = store.VaultIntentClosed }
			},
			calls: []string{"actor", "model", "intent", "role", "original", "intent"},
		},
		{
			name: "original revoked during role read-back", setup: func(f *issuerFixture) {
				f.onRole = func() { f.actorErr = access.ErrUnauthenticated }
			},
			calls: []string{"actor", "model", "item", "role", "original"}, err: access.ErrUnauthenticated,
		},
		{
			name: "original bytes do not match signed proof", setup: func(f *issuerFixture) {
				f.original = "different-access-credential"
			},
			calls: []string{"actor", "model", "item", "role", "original"}, err: access.ErrUnauthenticated,
		},
		{
			name: "Config head changed while revalidating the original", setup: func(f *issuerFixture) {
				f.onOriginal = func() { f.item.Version++ }
			},
			calls: []string{"actor", "model", "item", "role", "original", "item"},
		},
		{
			name: "exchange denied with sensitive upstream details", setup: func(f *issuerFixture) {
				f.exchangeErr = fmt.Errorf("exchange for %s: %w", issuerTestBearer, vaultkv.ErrPermissionDenied)
			},
			calls: []string{"actor", "model", "item", "role", "original", "item", "exchange"}, err: vaultkv.ErrPermissionDenied,
		},
		{
			name: "wrong signed final grant", setup: func(f *issuerFixture) {
				f.changeGrant = func(c *grantClaims) { c.VaultPath += "/different" }
			},
			calls: []string{"actor", "model", "item", "role", "original", "item", "exchange"},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newIssuerFixture(t, test.write)
			test.setup(f)
			grant, err := f.issuer.Issue(t.Context(), f.request)
			wantErr := test.err
			if wantErr == nil {
				wantErr = vaultkv.ErrUnavailable
			}
			if err != nil && strings.Contains(err.Error(), issuerTestBearer) {
				t.Fatal("issuer exposed the original credential in an error")
			}
			if !errors.Is(err, wantErr) || grant != (vaultkv.Grant{}) || !slices.Equal(f.calls, test.calls) {
				t.Fatalf("issuer returned %v, calls %v; want %v, calls %v", err, f.calls, wantErr, test.calls)
			}
		})
	}
}

func TestIssuerUsesEarlierRoleExpiry(t *testing.T) {
	f := newIssuerFixture(t, false)
	f.changeRole = func(role *roleClaims) { role.ExpiresAt-- }
	grant, err := f.issuer.Issue(t.Context(), f.request)
	wantExpiry := f.request.Deadline.Truncate(time.Second).Add(-time.Second)
	if err != nil || !grant.ExpiresAt.Equal(wantExpiry) || grant.MaxTokenTTL != int(f.config.Profile.TokenTTL) {
		t.Fatalf("earlier role proof expiry was not preserved: %v", err)
	}
}

func TestIssuerLateInvalidationPreventsVaultLogin(t *testing.T) {
	for _, test := range []struct {
		name  string
		write bool
		setup func(*issuerFixture)
		calls []string
		err   error
	}{
		{
			name: "intent closed during exchange", write: true, setup: func(f *issuerFixture) {
				f.onExchange = func() { f.pending.State = store.VaultIntentClosed }
			},
			calls: []string{"actor", "model", "intent", "role", "original", "intent", "exchange", "actor", "intent"},
			err:   vaultkv.ErrUnavailable,
		},
		{
			name: "original revoked during exchange", write: true, setup: func(f *issuerFixture) {
				f.onExchange = func() { f.actorErr = access.ErrUnauthenticated }
			},
			calls: []string{"actor", "model", "intent", "role", "original", "intent", "exchange", "actor"},
			err:   access.ErrUnauthenticated,
		},
		{
			name: "intent closed during credential recheck", write: true, setup: func(f *issuerFixture) {
				f.onActorRecheck = func() { f.pending.State = store.VaultIntentClosed }
			},
			calls: []string{"actor", "model", "intent", "role", "original", "intent", "exchange", "actor", "intent"},
			err:   vaultkv.ErrUnavailable,
		},
		{
			name: "Config head changed during credential recheck", setup: func(f *issuerFixture) {
				f.onActorRecheck = func() { f.item.Version++ }
			},
			calls: []string{"actor", "model", "item", "role", "original", "item", "exchange", "actor", "item"},
			err:   vaultkv.ErrUnavailable,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newIssuerFixture(t, test.write)
			test.setup(f)
			var vaultCalls atomic.Int32
			client := f.vault(func(w http.ResponseWriter, _ *http.Request) {
				vaultCalls.Add(1)
				w.WriteHeader(http.StatusServiceUnavailable)
			}, nil)
			var err error
			if test.write {
				err = client.Write(t.Context(), f.request.Access, f.request.Target, f.nonce, map[string]string{"value": issuerTestValue})
			} else {
				_, err = client.Read(t.Context(), f.request.Access, f.request.Target)
			}
			if !errors.Is(err, test.err) || !slices.Equal(f.calls, test.calls) || vaultCalls.Load() != 0 {
				t.Fatalf("operation error %v, calls %v, Vault calls %d; want %v and calls %v", err, f.calls, vaultCalls.Load(), test.err, test.calls)
			}
		})
	}
}

func TestIssuerRejectsDifferentVaultEndpoint(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*vaultkv.Endpoint)
	}{
		{"origin", func(endpoint *vaultkv.Endpoint) { endpoint.Origin = "https://other-vault.example" }},
		{"namespace", func(endpoint *vaultkv.Endpoint) { endpoint.Namespace = "installation/other" }},
		{"auth mount", func(endpoint *vaultkv.Endpoint) { endpoint.JWTMount = "jwt/other" }},
		{"KV mount", func(endpoint *vaultkv.Endpoint) { endpoint.KVMount = "other" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newIssuerFixture(t, false)
			var vaultCalls atomic.Int32
			client := f.vault(func(w http.ResponseWriter, _ *http.Request) {
				vaultCalls.Add(1)
				w.WriteHeader(http.StatusServiceUnavailable)
			}, test.change)
			values, err := client.Read(t.Context(), f.request.Access, f.request.Target)
			if !errors.Is(err, vaultkv.ErrUnavailable) || values != nil || len(f.calls) != 0 || vaultCalls.Load() != 0 {
				t.Fatalf("mismatched %s triggered issuance or login; error=%v calls=%v Vault calls=%d", test.name, err, f.calls, vaultCalls.Load())
			}
		})
	}
}

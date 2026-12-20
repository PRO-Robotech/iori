// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestOpenBaoNativeIssuePreservesOneUseAndExactAuditHashes(t *testing.T) {
	f := newNativeOpenBaoIssueFixture(t)
	credential, issuance, err := f.issue(t)
	if err != nil || credential.Token != nativeFixtureChild || credential.Claim != f.claim ||
		issuance.Query != (OpenBaoBindingIssuanceQuery{Claim: f.claim, Source: f.config.Audit}) ||
		issuance.AccessorHash != nativeFixtureHash("b") || issuance.CorrelationHash != nativeFixtureHash("c") ||
		!credential.ExpiresAt.Equal(issuance.ExpiresAt) || !issuance.IssuedAt.Before(issuance.ExpiresAt) ||
		issuance.ExpiresAt.After(f.nativeIssue.Add(f.config.TokenTTL)) || issuance.ExpiresAt.After(f.deadline) {
		t.Fatalf("the native token did not have complete bounded issuance evidence: %v", err)
	}
	if !slices.Equal(f.operations, []string{"epoch", "create", "lookup", "accessor", "correlation", "epoch"}) {
		t.Fatalf("unexpected number or ordering of exact native operations: %v", f.operations)
	}
	encoded, err := json.Marshal(issuance)
	if err != nil {
		t.Fatal("could not encode issuance evidence")
	}
	for _, private := range []string{nativeFixtureChild, nativeFixtureAccessor, "native-create-credential", "native-audit-credential", "native-lookup-credential"} {
		if bytes.Contains(encoded, []byte(private)) {
			t.Fatal("private token or accessor escaped into issuance evidence")
		}
	}
}

func TestOpenBaoNativeIssueRequiresTheConfirmedScopedEnrollment(t *testing.T) {
	for _, tc := range []struct {
		name  string
		alter func(*databaseidentity.OpenBaoEnrollment)
	}{
		{name: "current enrollment"},
		{name: "missing confirmation", alter: func(p *databaseidentity.OpenBaoEnrollment) { *p = databaseidentity.OpenBaoEnrollment{} }},
		{name: "changed generation", alter: func(p *databaseidentity.OpenBaoEnrollment) { p.Generation = brokerTestUID(85) }},
		{name: "changed namespace", alter: func(p *databaseidentity.OpenBaoEnrollment) { p.NamespaceID = "recreated" }},
		{name: "changed mount", alter: func(p *databaseidentity.OpenBaoEnrollment) { p.MountAccessor = "kv_recreated" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newNativeOpenBaoIssueFixture(t)
			namespace := openBaoEnvironmentNamespace(f.config.Scope)
			f.config.EnvironmentScoped, f.config.Generation = true, brokerTestUID(84)
			f.config.Audit.Vault.Namespace, f.config.Audit.MountAccessor = namespace, "kv_native"
			f.claim.Target.Vault = f.config.Audit.Vault
			f.config.CreateCredential = nativeFixtureRequestCredential("native-create-credential", openBaoNativeCreate+"binding-role", namespace)
			f.config.LookupCredential = nativeFixtureRequestCredential("native-lookup-credential", openBaoNativeLookup, namespace)
			pin := openBaoScopedEnrollment(f.config.Audit, f.config.Generation)
			verify := f.config.VerifyEnrollment
			f.config.VerifyEnrollment = func(ctx context.Context, q OpenBaoBindingIssuanceQuery) (OpenBaoBindingNativeEnrollment, error) {
				confirmation, err := verify(ctx, q)
				confirmation.Enrollment = pin
				if tc.alter != nil {
					tc.alter(&confirmation.Enrollment)
				}
				return confirmation, err
			}
			credential, issuance, err := f.issue(t)
			if tc.alter == nil {
				if err != nil || credential.Token != nativeFixtureChild || issuance.Enrollment != pin {
					t.Fatalf("native issuance lost its confirmed pin: %v", err)
				}
			} else if !errors.Is(err, dborderowner.ErrUnavailable) || credential != (OpenBaoBindingCredential{}) ||
				issuance != (OpenBaoBindingIssuance{}) || len(f.operations) != 0 {
				t.Fatalf("a native request was sent against an unconfirmed pin: %v", err)
			}
		})
	}
}

func TestOpenBaoNativeIssueRejectsScalarParametersForUnscopedEnrollment(t *testing.T) {
	f := newNativeOpenBaoIssueFixture(t)
	f.config.ScalarTokenCreate = true
	if _, err := NewOpenBaoBindingNativeIssuer(f.config); !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatalf("scalar parameters were enabled for an unscoped enrollment: %v", err)
	}
}

func TestOpenBaoNativeIssueFailsClosedWithoutExactEvidence(t *testing.T) {
	for _, tc := range []struct {
		name    string
		change  func(*nativeOpenBaoIssueFixture)
		creates int
	}{
		{"wrong literal path", func(f *nativeOpenBaoIssueFixture) { f.claim.Target.Binding.Reference.Path += "x" }, 0},
		{"different enrollment", func(f *nativeOpenBaoIssueFixture) { f.wrongEnrollment = true }, 0},
		{"borrowed credential", func(f *nativeOpenBaoIssueFixture) {
			f.config.LookupCredential = nativeFixtureRequestCredential("native-create-credential", openBaoNativeLookup, "tenant")
		}, 0},
		{"audit credential selected child namespace", func(f *nativeOpenBaoIssueFixture) {
			f.config.AuditCredential = nativeFixtureRequestCredential("native-audit-credential", openBaoNativeAudit+"owner", "tenant")
		}, 0},
		{"wrong initial audit salt epoch", func(f *nativeOpenBaoIssueFixture) { f.rotateAt = 1 }, 0},
		{"changed closing audit salt epoch", func(f *nativeOpenBaoIssueFixture) { f.rotateAt = 4 }, 1},
		{"wrapped response", func(f *nativeOpenBaoIssueFixture) { f.createWrap = true }, 1},
		{"unexpected native redirect", func(f *nativeOpenBaoIssueFixture) { f.createRedirect = true }, 1},
		{"native warning", func(f *nativeOpenBaoIssueFixture) { f.createWarning = true }, 1},
		{"inherited entity", func(f *nativeOpenBaoIssueFixture) { f.createChange = fieldChange("entity_id", "foreign") }, 1},
		{"inherited policies", func(f *nativeOpenBaoIssueFixture) {
			f.createChange = fieldChange("identity_policies", []string{"extra"})
		}, 1},
		{"unexpected default policy", func(f *nativeOpenBaoIssueFixture) {
			f.createChange = fieldChange("policies", []string{"exact-write", "default"})
		}, 1},
		{"renewable create", func(f *nativeOpenBaoIssueFixture) { f.createChange = fieldChange("renewable", true) }, 1},
		{"multiple uses", func(f *nativeOpenBaoIssueFixture) { f.lookupChange = fieldChange("num_uses", 0) }, 1},
		{"wrong source role", func(f *nativeOpenBaoIssueFixture) { f.lookupChange = fieldChange("role", "other") }, 1},
		{"wrong actual lookup namespace", func(f *nativeOpenBaoIssueFixture) { f.lookupChange = fieldChange("namespace_path", "other/") }, 1},
		{"nonredacted lookup", func(f *nativeOpenBaoIssueFixture) { f.lookupChange = fieldChange("id", nativeFixtureChild) }, 1},
		{"native expiry longer than configured", func(f *nativeOpenBaoIssueFixture) { f.overlong = true }, 1},
		{"deadline shorter than one native second", func(f *nativeOpenBaoIssueFixture) { f.operationWindow = 500 * time.Millisecond }, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newNativeOpenBaoIssueFixture(t)
			tc.change(f)
			credential, issuance, err := f.issue(t)
			creates := 0
			for _, operation := range f.operations {
				if operation == "create" {
					creates++
				}
			}
			if (!errors.Is(err, dborderowner.ErrDenied) && !errors.Is(err, dborderowner.ErrUnavailable)) ||
				credential != (OpenBaoBindingCredential{}) || issuance != (OpenBaoBindingIssuance{}) || creates != tc.creates {
				t.Fatal("unverified token was released or its native create was repeated")
			}
		})
	}
}

func TestOpenBaoNativeIssueUsesAuthenticatedTLSAndDeclinesRedirects(t *testing.T) {
	f := newNativeOpenBaoIssueFixture(t)
	issuer, err := NewOpenBaoBindingNativeIssuer(f.config)
	if err != nil {
		t.Fatal(err)
	}
	transport := issuer.client.Transport.(*http.Transport)
	tlsClient := transport.TLSClientConfig
	if tlsClient.MinVersion != tls.VersionTLS13 || tlsClient.InsecureSkipVerify || tlsClient.RootCAs == f.config.RootCAs ||
		transport.Proxy != nil || !transport.DisableKeepAlives || !transport.DisableCompression {
		t.Fatal("native issuer did not constrain TLS and transport")
	}
	pin := &x509.Certificate{RawSubjectPublicKeyInfo: []byte("native fixture enrolled key")}
	replaced := &x509.Certificate{RawSubjectPublicKeyInfo: []byte("native fixture replacement key")}
	if tlsClient.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{pin}}) != nil ||
		tlsClient.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{replaced}}) == nil ||
		tlsClient.VerifyConnection(tls.ConnectionState{}) == nil ||
		!errors.Is(issuer.client.CheckRedirect(nil, nil), http.ErrUseLastResponse) {
		t.Fatal("native issuer did not pin the exact peer or accepted a redirect")
	}
}

func TestOpenBaoNativeIssueRefusesActualLeaseBeyondPermitDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newNativeOpenBaoIssueFixture(t)
		f.operationWindow = 2600 * time.Millisecond
		f.config.ClockUncertainty = 400 * time.Millisecond
		f.nativeClockOffset = 350 * time.Millisecond
		credential, issuance, err := f.issue(t)
		if !errors.Is(err, dborderowner.ErrUnavailable) || credential.Token != "" || !issuance.ExpiresAt.IsZero() ||
			!slices.Equal(f.operations, []string{"epoch", "create", "lookup"}) {
			t.Fatal("a native TTL that could outlive the permit was admitted")
		}
	})
}

const (
	nativeFixtureChild    = "s.native-fixture-limited-child"
	nativeFixtureAccessor = "native-fixture-redacted-accessor"
)

type nativeOpenBaoIssueFixture struct {
	t                 *testing.T
	config            OpenBaoBindingNativeIssuerConfig
	claim             OpenBaoBindingClaim
	deadline          time.Time
	nativeIssue       time.Time
	nativeTTL         time.Duration
	nativeClockOffset time.Duration
	operationWindow   time.Duration
	operations        []string
	auditCalls        int
	rotateAt          int
	wrongEnrollment   bool
	overlong          bool
	createWrap        bool
	createRedirect    bool
	createWarning     bool
	createChange      func(map[string]any)
	lookupChange      func(map[string]any)
}

func newNativeOpenBaoIssueFixture(t *testing.T) *nativeOpenBaoIssueFixture {
	t.Helper()
	addr := store.Address{AccountID: "acct", ProjectID: "project", ApplicationID: "iap-00000000000000000", EnvironmentID: "ien-00000000000000000"}
	endpoint := vaultkv.Endpoint{Origin: "https://native-bao.example", Namespace: "tenant", KVMount: "database", AuthMode: vaultkv.AuthProtectedOAuth}
	scope := dborderowner.Scope{InstallationID: "install", Address: addr}
	prefix, sourceID := "database/data/env", "db-"+strings.Repeat("a", 64)
	roots := x509.NewCertPool()
	roots.AddCert(&x509.Certificate{Raw: []byte{1}, RawSubject: []byte{1}})
	f := &nativeOpenBaoIssueFixture{t: t, operationWindow: 3 * time.Second}
	f.config = OpenBaoBindingNativeIssuerConfig{
		Scope: scope, Audit: OpenBaoAuditSource{Vault: endpoint, DeviceID: "owner-audit",
			DeviceEpoch: "32200000-0000-4000-8000-000000000000", NamespaceID: "tenant-namespace", MountAccessor: "kv-accessor"},
		VaultPathPrefix: prefix, AuditDevicePath: "owner", AuditEpochHMAC: nativeFixtureHash("a"), RootCAs: roots,
		ServerSPKISHA256: sha256.Sum256([]byte("native fixture enrolled key")), Timeout: 3 * time.Second, TokenTTL: 2 * time.Second,
		VerifyEnrollment: func(_ context.Context, q OpenBaoBindingIssuanceQuery) (OpenBaoBindingNativeEnrollment, error) {
			if f.wrongEnrollment {
				q.Source.DeviceID = "other"
			}
			return OpenBaoBindingNativeEnrollment{Query: q, Role: "binding-role", Policy: "exact-write", ValidUntil: time.Now().Add(10 * time.Second)}, nil
		},
		CreateCredential: nativeFixtureRequestCredential("native-create-credential", openBaoNativeCreate+"binding-role", endpoint.Namespace),
		LookupCredential: nativeFixtureRequestCredential("native-lookup-credential", openBaoNativeLookup, endpoint.Namespace),
		AuditCredential:  nativeFixtureRequestCredential("native-audit-credential", openBaoNativeAudit+"owner", ""),
	}
	f.claim = OpenBaoBindingClaim{Target: OpenBaoBindingTarget{Vault: endpoint,
		Binding: dborderowner.Binding{SourceID: sourceID, LogicalVersion: "initial",
			Reference: workloaddelivery.Reference{Path: prefix + "/" + sourceID, Version: "1"}}},
		Request: dborderowner.EffectRequest{RequestID: "32200000-0000-4000-8000-000000000001", Intent: dborderowner.EffectIntent{
			Operation: dborderowner.CreateBinding, Order: dborderowner.EffectOrder{
				Key: dborderowner.Key{Scope: scope, RequestID: "db-order"}, AttemptID: "32200000-0000-4000-8000-000000000002",
				DecisionID: "32200000-0000-4000-8000-000000000003",
			},
		}}}
	return f
}

func (f *nativeOpenBaoIssueFixture) issue(t *testing.T) (OpenBaoBindingCredential, OpenBaoBindingIssuance, error) {
	t.Helper()
	issuer, err := NewOpenBaoBindingNativeIssuer(f.config)
	if err != nil {
		t.Fatal(err)
	}
	issuer.client.Transport = f
	ctx, cancel := context.WithTimeout(context.Background(), f.operationWindow)
	defer cancel()
	f.deadline, _ = ctx.Deadline()
	return issuer.Issue(ctx, f.claim)
}

func (f *nativeOpenBaoIssueFixture) RoundTrip(request *http.Request) (*http.Response, error) {
	f.t.Helper()
	if request.URL.Scheme != "https" || request.URL.Host != "native-bao.example" || request.URL.RawQuery != "" ||
		request.Method != http.MethodPost || request.Header.Get("X-Vault-No-Request-Forwarding") != "true" || request.GetBody != nil {
		f.t.Fatal("native request had unexpected transport or replay properties")
	}
	if request.Body == nil {
		f.t.Fatal("expected a native request body")
	}
	defer request.Body.Close()
	var body map[string]any
	if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
		f.t.Fatal("could not decode native request")
	}
	root := map[string]any{"request_id": "10000000-0000-0000-0000-000000000001", "lease_id": "", "lease_duration": 0,
		"renewable": false, "auth": nil, "wrap_info": nil, "warnings": nil, "data": nil}
	namespace := request.Header.Get("X-Vault-Namespace")
	token := request.Header.Get("X-Vault-Token")
	switch request.URL.Path {
	case "/v1/" + openBaoNativeCreate + "binding-role":
		f.operations = append(f.operations, "create")
		ttl, err := time.ParseDuration(body["ttl"].(string))
		if err != nil || ttl != f.config.TokenTTL || token != "native-create-credential" || namespace != f.config.Audit.Vault.Namespace ||
			!nativeOpenBaoPolicy(body["policies"], "exact-write") || len(body) != 7 || body["renewable"] != false ||
			body["num_uses"] != float64(1) || body["type"] != "service" || body["no_default_policy"] != true ||
			body["explicit_max_ttl"] != body["ttl"] {
			f.t.Fatal("native request did not use the exact role and one-use parameters")
		}
		f.nativeIssue, f.nativeTTL = time.Now().UTC().Add(f.nativeClockOffset), ttl
		auth := map[string]any{"client_token": nativeFixtureChild, "accessor": nativeFixtureAccessor, "policies": []string{"exact-write"},
			"token_policies": []string{"exact-write"}, "lease_duration": int64(ttl.Seconds()), "renewable": false,
			"entity_id": "", "token_type": "service", "orphan": true, "num_uses": 1}
		if f.createChange != nil {
			f.createChange(auth)
		}
		root["auth"] = auth
		if f.createWrap {
			root["wrap_info"] = map[string]string{"token": "native-fixture-wrapper"}
		}
		if f.createWarning {
			root["warnings"] = []string{"native-fixture-private-warning"}
		}
		if f.createRedirect {
			return &http.Response{StatusCode: http.StatusTemporaryRedirect,
				Header: http.Header{"Location": {"https://wrong.example/"}}, Body: http.NoBody}, nil
		}
	case "/v1/" + openBaoNativeLookup:
		f.operations = append(f.operations, "lookup")
		if token != "native-lookup-credential" || namespace != f.config.Audit.Vault.Namespace || len(body) != 1 || body["accessor"] != nativeFixtureAccessor {
			f.t.Fatal("lookup did not use its independent exact accessor credential")
		}
		expiry := f.nativeIssue.Add(f.nativeTTL)
		if f.overlong {
			expiry = f.deadline.Add(time.Second)
		}
		data := map[string]any{"id": "", "accessor": nativeFixtureAccessor, "policies": []string{"exact-write"},
			"path": openBaoNativeCreate + "binding-role", "num_uses": 1, "orphan": true, "entity_id": "",
			"creation_ttl": int64(f.nativeTTL.Seconds()), "explicit_max_ttl": int64(f.nativeTTL.Seconds()), "ttl": 1,
			"issue_time": f.nativeIssue, "expire_time": expiry, "type": "service", "role": "binding-role",
			"namespace_path": f.config.Audit.Vault.Namespace + "/", "renewable": false}
		if f.lookupChange != nil {
			f.lookupChange(data)
		}
		root["data"] = data
	case "/v1/" + openBaoNativeAudit + "owner":
		if token != "native-audit-credential" || namespace != "" || len(body) != 1 {
			f.t.Fatal("audit HMAC did not use its separate root-namespace path")
		}
		f.auditCalls++
		var hash string
		switch body["input"] {
		case OpenBaoBindingAuditEpochInput(f.config.Audit):
			f.operations = append(f.operations, "epoch")
			hash = f.config.AuditEpochHMAC
		case nativeFixtureAccessor:
			f.operations = append(f.operations, "accessor")
			hash = nativeFixtureHash("b")
		case f.claim.Request.RequestID:
			f.operations = append(f.operations, "correlation")
			hash = nativeFixtureHash("c")
		default:
			f.t.Fatal("unexpected value passed to the native HMAC authority")
		}
		if f.auditCalls == f.rotateAt {
			hash = nativeFixtureHash("d")
		}
		root["data"], root["hash"] = map[string]any{"hash": hash}, hash
	default:
		f.t.Fatal("requested a non-enrolled native endpoint")
	}
	raw, err := json.Marshal(root)
	if err != nil {
		f.t.Fatal("could not encode native fixture result")
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(bytes.NewReader(raw)), ContentLength: int64(len(raw))}, nil
}

func nativeFixtureRequestCredential(token, path, namespace string) OpenBaoBindingNativeCredentialSource {
	return func(context.Context, OpenBaoBindingNativeEnrollment) (OpenBaoBindingNativeRequestCredential, error) {
		return OpenBaoBindingNativeRequestCredential{Token: token, Path: path, Namespace: namespace, ExpiresAt: time.Now().Add(10 * time.Second)}, nil
	}
}

func nativeFixtureHash(char string) string { return "hmac-sha256:" + strings.Repeat(char, 64) }

func fieldChange(key string, value any) func(map[string]any) {
	return func(object map[string]any) { object[key] = value }
}

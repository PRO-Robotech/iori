// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kanameauthority

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/tokenpolicy"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/ioricred"
)

const (
	controllerTestSA       = "sva0123456789abcdefg"
	controllerTestAccount  = "acc0123456789abcdefg"
	controllerTestClient   = "soc0123456789abcdefg"
	controllerTestOp       = "iop0123456789abcdefg"
	controllerTestAudience = "https://iori-private.example"
	controllerTestIssuerID = "issuer-test-key"
	controllerTestDelegate = "service_account:sva1123456789abcdefg"
	controllerTestAuth     = "delegated.fixture.credential"
	controllerTestSecret   = "test-only authority error payload must stay private"
)

func TestControllerCredentialEnrollmentAndRenewal(t *testing.T) {
	w := newControllerEnrollmentWorld(t, "")
	if err := EnrollControllerCredential(t.Context(), w.configuration(), &w.fence); err != nil {
		t.Fatal(err)
	}
	assertControllerCalls(t, w, 1, 1, 1)
	material := w.fence.material
	if material.Profile.ClientID != controllerTestClient || material.Profile.SubjectID() != "service_account:"+controllerTestSA ||
		material.Profile.AccountID != controllerTestAccount || material.Profile.Audience != controllerTestAudience ||
		!bytes.Equal(material.PrivateKey, w.privatePEM) || !material.KeyExpiresAt.Equal(w.expiry) {
		t.Fatal("the committed Secret data is not the exact issued credential")
	}
	config := w.configuration()
	minter, err := OpenControllerCredentialMinter(ControllerCredentialMinterConfig{
		Profile: material.Profile, Issuance: config.Issuance, PrivateKey: material.PrivateKey, KeyExpiresAt: material.KeyExpiresAt,
		MaxTokenTTL: config.MaxTokenTTL, TokenKeys: config.TokenKeys, ReadTokenKey: config.ReadTokenKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer minter.Close()
	if token, err := minter.Mint(t.Context()); err != nil || token.Bearer == "" || token.ExpiresAt.Before(time.Now()) {
		t.Fatal("the installed workload could not renew with the committed key")
	}
	assertControllerCalls(t, w, 1, 2, 1)
	if err := EnrollControllerCredential(t.Context(), w.configuration(), &w.fence); !errors.Is(err, ErrControllerEnrollmentClaim) {
		t.Fatalf("a ready enrollment must keep its original key: %v", err)
	}
	assertControllerCalls(t, w, 1, 2, 1)
}

func TestControllerCredentialEnrollmentRejectsPreflightBoundaries(t *testing.T) {
	for _, mode := range []string{"system admin", "other delegate", "old delegate assertion", "wrong owning account", "disabled service account", "issue permission denied", "stale issue permission", "management TLS pin", "management redirect", "same public audience"} {
		t.Run(mode, func(t *testing.T) {
			w := newControllerEnrollmentWorld(t, mode)
			cfg := w.configuration()
			if mode == "management TLS pin" {
				cfg.Management.LeafSPKI[0] ^= 1
			}
			if mode == "same public audience" {
				cfg.PublicAudience = cfg.Audience
			}
			if err := EnrollControllerCredential(t.Context(), cfg, &w.fence); err == nil || strings.Contains(err.Error(), controllerTestSecret) {
				t.Fatalf("unsafe enrollment result: %v", err)
			}
			assertControllerCalls(t, w, 0, 0, 0)
			if w.fence.claimed.Attempt != "" {
				t.Fatal("failed preflight consumed a publication claim")
			}
		})
	}
}

func TestControllerCredentialEnrollmentNeverReissuesAfterClaim(t *testing.T) {
	for _, test := range []struct {
		mode             string
		mints, publishes int
	}{
		{"provider response lost", 0, 0},
		{"operation identity changed", 0, 0},
		{"malformed operation ID", 0, 0},
		{"malformed operation client ID", 0, 0},
		{"wrong operation audience", 0, 0},
		{"native key differs from private material", 0, 0},
		{"issuance TLS pin", 0, 0},
		{"wrong signed account", 1, 0},
		{"extra signed audiences", 1, 0},
		{"repeated token response fields", 1, 0},
		{"live identity mismatch", 1, 0},
		{"publication response lost", 1, 1},
	} {
		t.Run(test.mode, func(t *testing.T) {
			w := newControllerEnrollmentWorld(t, test.mode)
			cfg := w.configuration()
			if test.mode == "issuance TLS pin" {
				cfg.Issuance.LeafSPKI[0] ^= 1
			}
			if err := EnrollControllerCredential(t.Context(), cfg, &w.fence); !errors.Is(err, ErrControllerEnrollmentOutcomeUnknown) ||
				strings.Contains(err.Error(), controllerTestSecret) || strings.Contains(err.Error(), "PRIVATE KEY") {
				t.Fatalf("the result must require safe reconciliation: %v", err)
			}
			if err := EnrollControllerCredential(t.Context(), cfg, &w.fence); !errors.Is(err, ErrControllerEnrollmentClaim) {
				t.Fatalf("an ambiguous enrollment was retried: %v", err)
			}
			assertControllerCalls(t, w, 1, test.mints, test.publishes)
		})
	}
}

type controllerEnrollmentTestFence struct {
	mu          sync.Mutex
	claimed     ControllerEnrollmentIntent
	material    ControllerCredentialMaterial
	publishes   int
	losePublish bool
}

func (f *controllerEnrollmentTestFence) ClaimControllerCredential(_ context.Context, intent ControllerEnrollmentIntent) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.claimed.Attempt != "" || intent.Attempt == "" {
		return errors.New(controllerTestSecret)
	}
	f.claimed = intent
	return nil
}

func (f *controllerEnrollmentTestFence) PublishControllerCredential(_ context.Context, intent ControllerEnrollmentIntent, material ControllerCredentialMaterial) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.claimed != intent || f.publishes != 0 {
		return errors.New(controllerTestSecret)
	}
	f.publishes++
	material.PrivateKey = bytes.Clone(material.PrivateKey)
	f.material = material
	if f.losePublish {
		return errors.New(controllerTestSecret)
	}
	return nil
}

type controllerEnrollmentWorld struct {
	t            *testing.T
	mode         string
	management   *httptest.Server
	issuance     *httptest.Server
	private      *ecdsa.PrivateKey
	privatePEM   []byte
	issuerPEM    []byte
	issuerKey    ed25519.PrivateKey
	created      time.Time
	expiry       time.Time
	fence        controllerEnrollmentTestFence
	mu           sync.Mutex
	request      iamv1.IssueSAKeyRequest
	issues       int
	assertionIDs []string
	lastToken    string
}

func newControllerEnrollmentWorld(t *testing.T, mode string) *controllerEnrollmentWorld {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	public, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	created := time.Now().UTC().Truncate(time.Second)
	w := &controllerEnrollmentWorld{t: t, mode: mode, private: key, created: created, expiry: created.Add(time.Hour), issuerKey: signer,
		privatePEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}), issuerPEM: controllerTestPublicPEM(t, public),
		fence: controllerEnrollmentTestFence{losePublish: mode == "publication response lost"},
	}
	w.issuance = httptest.NewTLSServer(http.HandlerFunc(w.mint))
	w.management = httptest.NewTLSServer(http.HandlerFunc(w.manage))
	t.Cleanup(w.management.Close)
	t.Cleanup(w.issuance.Close)
	return w
}

func (w *controllerEnrollmentWorld) configuration() ControllerEnrollmentConfig {
	peer := func(server *httptest.Server) ControllerEnrollmentHTTPSPeer {
		trust := x509.NewCertPool()
		trust.AddCert(server.Certificate())
		return ControllerEnrollmentHTTPSPeer{Origin: server.URL, RootCAs: trust,
			LeafSPKI: sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)}
	}
	return ControllerEnrollmentConfig{
		InstallationID: "iori-kind", KeyName: "controller-enrollment", ServiceAccountName: "controller-service",
		ServiceAccountID: controllerTestSA, AccountID: controllerTestAccount, ControllerPeerURI: "spiffe://iori.example/ns/prt-iori/sa/controller",
		Audience: controllerTestAudience, PublicAudience: "https://iori-public.example", DelegatedSubject: controllerTestDelegate,
		KeyTTL: time.Hour, MaxTokenTTL: 15 * time.Minute, Management: peer(w.management), Issuance: peer(w.issuance),
		TokenKeys:    []ioricred.KeyConfig{{ID: controllerTestIssuerID, Algorithm: tokenpolicy.AlgEdDSA, PEMFile: "/token-issuer.pem"}},
		ReadTokenKey: func(string, int) ([]byte, error) { return bytes.Clone(w.issuerPEM), nil },
		DelegatedBearer: func(_ context.Context, intent ControllerEnrollmentIntent) ([]byte, error) {
			if intent.ServiceAccountID != controllerTestSA || intent.AccountID != controllerTestAccount || intent.Audience != controllerTestAudience {
				return nil, errors.New(controllerTestSecret)
			}
			return []byte(controllerTestAuth), nil
		},
		LiveIdentity: w.liveIdentity,
	}
}

func (w *controllerEnrollmentWorld) liveIdentity(_ context.Context, profile ControllerCredentialProfile, bearer string) (access.Actor, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if bearer != w.lastToken || profile.ClientID != controllerTestClient || profile.AccountID != controllerTestAccount {
		return access.Actor{}, errors.New(controllerTestSecret)
	}
	var claim struct{ Exp int64 }
	if !decodeBootstrapPart(strings.Split(bearer, ".")[1], &claim) {
		return access.Actor{}, errors.New(controllerTestSecret)
	}
	actor := access.Actor{SubjectID: "service_account:" + controllerTestSA, AccountID: controllerTestAccount,
		ClientID: controllerTestClient, ExpiresAt: time.Unix(claim.Exp, 0)}
	if w.mode == "live identity mismatch" {
		actor.AccountID = "acc1123456789abcdefg"
	}
	return actor, nil
}

func (w *controllerEnrollmentWorld) manage(writer http.ResponseWriter, request *http.Request) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if request.Header.Get("Authorization") != "Bearer "+controllerTestAuth || request.URL.RawQuery != "" {
		http.Error(writer, controllerTestSecret, http.StatusUnauthorized)
		return
	}
	switch request.Method + " " + request.URL.Path {
	case "GET " + controllerManagementIdentity:
		if w.mode == "management redirect" {
			http.Redirect(writer, request, w.issuance.URL+controllerTokenPath, http.StatusTemporaryRedirect)
			return
		}
		subject, checked := controllerTestDelegate, time.Now()
		if w.mode == "other delegate" {
			subject = "user:wrong-user"
		}
		if w.mode == "old delegate assertion" {
			checked = checked.Add(-time.Hour)
		}
		controllerTestProto(w.t, writer, &iamv1.WhoAmIResponse{Subject: subject, SystemAdmin: w.mode == "system admin", CheckedAt: timestamppb.New(checked)})
	case "GET " + controllerServiceAccountPath + controllerTestSA:
		account := controllerTestAccount
		if w.mode == "wrong owning account" {
			account = "acc1123456789abcdefg"
		}
		controllerTestProto(w.t, writer, &iamv1.ServiceAccount{Id: controllerTestSA, AccountId: account,
			Name: "controller-service", Enabled: w.mode != "disabled service account"})
	case "POST " + controllerManagementCheck:
		var query iamv1.AuthorizeCheckRequest
		raw, err := io.ReadAll(request.Body)
		if err != nil || protojson.Unmarshal(raw, &query) != nil || query.GetSubject() != controllerTestDelegate ||
			query.GetAction() != "iam.issue_s_a_keies.issue" || query.GetRequiredRelation() != "v_update" ||
			query.GetResource().GetType() != "iam_service_account" || query.GetResource().GetId() != controllerTestSA {
			w.t.Error("controller did not check the delegated issuer's exact permission")
			http.Error(writer, controllerTestSecret, http.StatusBadRequest)
			return
		}
		checked := time.Now()
		if w.mode == "stale issue permission" {
			checked = checked.Add(-time.Hour)
		}
		controllerTestProto(w.t, writer, &iamv1.AuthorizeCheckResponse{
			Allowed: w.mode != "issue permission denied", CheckedAt: timestamppb.New(checked),
		})
	case "POST " + controllerServiceAccountPath + controllerTestSA + "/keys":
		w.issues++
		if w.mode == "provider response lost" {
			http.Error(writer, controllerTestSecret, http.StatusServiceUnavailable)
			return
		}
		raw, err := io.ReadAll(request.Body)
		if err != nil || protojson.Unmarshal(raw, &w.request) != nil || w.request.GetServiceAccountId() != controllerTestSA ||
			w.request.GetName() != "controller-enrollment" || w.request.GetTtlSeconds() != 3600 ||
			!slices.Equal(w.request.GetAudience(), []string{controllerTestAudience}) || w.request.GetLabels()["iori-installation"] != "iori-kind" ||
			w.request.GetLabels()["iori-enrollment"] == "" || w.request.GetCredentialKind() != iamv1.CredentialKind_CREDENTIAL_KIND_KEYPAIR ||
			w.request.GetCreatedByUserId() != "" || len(w.request.GetTrustedSubjects()) != 0 {
			w.t.Error("controller did not request one exact native keypair")
			http.Error(writer, controllerTestSecret, http.StatusBadRequest)
			return
		}
		controllerTestProto(w.t, writer, w.operation(false))
	case "GET " + controllerOperationPath + controllerTestOp:
		controllerTestProto(w.t, writer, w.operation(true))
	default:
		w.t.Error("unexpected provider management request")
		http.Error(writer, controllerTestSecret, http.StatusBadRequest)
	}
}

func (w *controllerEnrollmentWorld) operation(done bool) *operationpb.Operation {
	operationID, keyID := controllerTestOp, controllerTestClient
	if w.mode == "malformed operation ID" {
		operationID = "iop0123456789abcdefG"
	}
	if w.mode == "malformed operation client ID" {
		keyID = "soc0123456789abcdefo"
	}
	if done && w.mode == "operation identity changed" {
		keyID = "soc1123456789abcdefg"
	}
	metadata, err := anypb.New(&iamv1.IssueSAKeyMetadata{KeyId: keyID, ServiceAccountId: controllerTestSA, AccountId: controllerTestAccount})
	if err != nil {
		w.t.Error(err)
	}
	operation := &operationpb.Operation{Id: operationID, Done: done, Metadata: metadata}
	if !done {
		return operation
	}
	audience, public := controllerTestAudience, controllerTestPublicPEM(w.t, w.private.Public())
	if w.mode == "wrong operation audience" {
		audience = "https://unrelated.example"
	}
	if w.mode == "native key differs from private material" {
		public = w.issuerPEM
	}
	result, err := anypb.New(&iamv1.IssueSAKeyResponse{ClientId: keyID, KeyId: keyID, Algorithm: tokenpolicy.AlgES256,
		PrivateKeyPem: string(w.privatePEM), PublicKeyPem: string(public), Audiences: []string{audience},
		Key: &iamv1.ServiceAccountOAuthClient{Id: keyID, SvaId: controllerTestSA, Name: w.request.GetName(),
			Labels: w.request.GetLabels(), CredentialKind: iamv1.CredentialKind_CREDENTIAL_KIND_KEYPAIR,
			CreatedAt: timestamppb.New(w.created), ExpiresAt: timestamppb.New(w.expiry)},
	})
	if err != nil {
		w.t.Error(err)
	}
	operation.Result = &operationpb.Operation_Response{Response: result}
	return operation
}

func (w *controllerEnrollmentWorld) mint(writer http.ResponseWriter, request *http.Request) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if request.Method != "POST" || request.URL.Path != controllerTokenPath || request.Header.Get("Authorization") != "" ||
		request.ParseForm() != nil || len(request.PostForm) != 4 || !slices.Equal(request.PostForm["audience"], []string{controllerTestAudience}) ||
		request.PostForm.Get("grant_type") != tokenpolicy.GrantTypeClientCredentials ||
		request.PostForm.Get("client_assertion_type") != tokenpolicy.ClientAssertionType {
		w.t.Error("unexpected controller token form or leaked management credential")
		http.Error(writer, controllerTestSecret, http.StatusBadRequest)
		return
	}
	parts := strings.Split(request.PostForm.Get("client_assertion"), ".")
	var header struct{ Typ, Kid, Alg string }
	var claim struct {
		Iss, Sub, Jti string
		Aud           []string
		Iat, Exp      int64
	}
	if len(parts) != 3 || !decodeBootstrapPart(parts[0], &header) || !decodeBootstrapPart(parts[1], &claim) ||
		header.Typ != tokenpolicy.TokenTypeClientAssertion || header.Kid != controllerTestClient || header.Alg != tokenpolicy.AlgES256 ||
		claim.Iss != controllerTestClient || claim.Sub != controllerTestClient || !slices.Equal(claim.Aud, []string{w.issuance.URL}) ||
		claim.Exp-claim.Iat != 30 || claim.Jti == "" || slices.Contains(w.assertionIDs, claim.Jti) || !controllerTestAssertionSignature(w.private, parts) {
		w.t.Error("native issuer did not receive a valid new assertion bound to the key")
		http.Error(writer, controllerTestSecret, http.StatusUnauthorized)
		return
	}
	w.assertionIDs = append(w.assertionIDs, claim.Jti)
	w.lastToken = w.token(len(w.assertionIDs))
	writer.Header().Set("Content-Type", "application/json")
	if w.mode == "repeated token response fields" {
		_, _ = fmt.Fprintf(writer, `{"access_token":%q,"token_type":"Bearer","token_type":"Bearer","expires_in":900,"scope":""}`, w.lastToken)
		return
	}
	_ = json.NewEncoder(writer).Encode(map[string]any{"access_token": w.lastToken, "token_type": "Bearer", "expires_in": 900, "scope": ""})
}

func (w *controllerEnrollmentWorld) token(sequence int) string {
	account, audience := controllerTestAccount, []string{controllerTestAudience}
	if w.mode == "wrong signed account" {
		account = "acc1123456789abcdefg"
	}
	if w.mode == "extra signed audiences" {
		audience = append(audience, "https://unrelated.example")
	}
	issued := time.Now().UTC().Truncate(time.Second)
	head, _ := json.Marshal(map[string]string{"typ": tokenpolicy.TokenTypeAccess, "alg": tokenpolicy.AlgEdDSA, "kid": controllerTestIssuerID})
	body, _ := json.Marshal(map[string]any{"iss": w.issuance.URL, "sub": controllerTestSA, "aud": audience,
		"jti": fmt.Sprintf("test-token-%d", sequence), "iat": issued.Unix(), "nbf": issued.Unix(), "exp": issued.Add(15 * time.Minute).Unix(),
		"kaname_principal_id": controllerTestSA, "kaname_principal_type": "service_account",
		"kaname_account_id": account, "kaname_active_account": account, "kaname_sa_key_id": controllerTestClient, "kaname_external_id": controllerTestClient,
	})
	input := base64.RawURLEncoding.EncodeToString(head) + "." + base64.RawURLEncoding.EncodeToString(body)
	return input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(w.issuerKey, []byte(input)))
}

func controllerTestAssertionSignature(key *ecdsa.PrivateKey, parts []string) bool {
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	return err == nil && len(signature) == 64 && ecdsa.Verify(&key.PublicKey, digest[:],
		new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:]))
}

func controllerTestPublicPEM(t *testing.T, public any) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Error(err)
		return nil
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func controllerTestProto(t *testing.T, writer http.ResponseWriter, message proto.Message) {
	t.Helper()
	raw, err := protojson.Marshal(message)
	if err != nil {
		t.Error(err)
		http.Error(writer, controllerTestSecret, http.StatusInternalServerError)
		return
	}
	writer.Header().Set("Content-Type", "application/json")
	_, _ = writer.Write(raw)
}

func assertControllerCalls(t *testing.T, w *controllerEnrollmentWorld, issues, mints, publishes int) {
	t.Helper()
	w.mu.Lock()
	defer w.mu.Unlock()
	w.fence.mu.Lock()
	defer w.fence.mu.Unlock()
	if w.issues != issues || len(w.assertionIDs) != mints || w.fence.publishes != publishes {
		t.Errorf("calls (issue %d, mint %d, publish %d), expected (%d, %d, %d)", w.issues, len(w.assertionIDs), w.fence.publishes, issues, mints, publishes)
	}
}

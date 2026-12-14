// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestProtectedVaultProofBindsOperationMatrix(t *testing.T) {
	f := newProtectedProofFixture(t)
	for _, tc := range []struct {
		kind      vaultkv.Kind
		action    string
		rpc       string
		expected  int64
		allocated int64
	}{
		{vaultkv.KindSecret, "create", ioriv1.SecretService_Create_FullMethodName, 0, 1},
		{vaultkv.KindSecret, "update", ioriv1.SecretService_Update_FullMethodName, 5, 9},
		{vaultkv.KindSecret, "delete", ioriv1.SecretService_Delete_FullMethodName, 5, 5},
		{vaultkv.KindConfig, "create", ioriv1.ConfigService_Create_FullMethodName, 0, 1},
		{vaultkv.KindConfig, "update", ioriv1.ConfigService_Update_FullMethodName, 5, 9},
		{vaultkv.KindConfig, "delete", ioriv1.ConfigService_Delete_FullMethodName, 5, 5},
	} {
		t.Run(string(tc.kind)+"/"+tc.action, func(t *testing.T) {
			write := f.write(t, tc.kind, tc.rpc, tc.expected, tc.allocated, tc.action == "delete")
			wantObject := "iori_" + string(tc.kind) + ":" + write.Request.Target.ResourceID
			if tc.action == "create" {
				wantObject = "iori_environment:" + write.Request.Target.EnvironmentID
			}
			want := []Authorization{{wantObject, "v_" + tc.action + string(tc.kind)}}
			written := f.roundTrip(t, write, want)
			if written.Scope.ACL.Capability != "create" || written.Scope.IntentID != scopeTestOp {
				t.Fatalf("unexpected write scope: %+v", written.Scope)
			}
			recover := write
			recover.Body = nil
			recover.Request.Purpose, recover.Request.Operation = vaultkv.PurposeRecover, vaultkv.OperationSubkeysRead
			readback := f.roundTrip(t, recover, want)
			if readback.Scope.ACL.Capability != "read" || readback.Scope.ACLDigest == written.Scope.ACLDigest ||
				readback.Scope.IntentID != write.Request.Access.IntentID || readback.Scope.MarkerDigest != write.Request.MarkerDigest {
				t.Fatalf("unexpected recovery scope: %+v", readback.Scope)
			}
		})
	}

	config := f.request
	f.roundTrip(t, vaultkv.ProtectedOperation{Request: config}, []Authorization{
		{"iori_config:" + config.Target.ResourceID, "v_readconfig"},
		{"iori_config:" + config.Target.ResourceID, "v_readconfigvalues"},
	})
	secret := config
	secret.Target.Kind, secret.Target.ResourceID = vaultkv.KindSecret, "ise-0123456789abcdefg"
	secret.Access.RPC = ioriv1.SecretService_ReadValue_FullMethodName
	setScopeFixturePath(t, &secret)
	f.roundTrip(t, vaultkv.ProtectedOperation{Request: secret}, []Authorization{
		{"iori_secret:" + secret.Target.ResourceID, "v_readsecretvalue"},
	})
	config.Access.RPC = ioriv1.EnvironmentService_ReplaceSpec_FullMethodName
	config.Purpose, config.Operation = vaultkv.PurposeReference, vaultkv.OperationSubkeysRead
	f.roundTrip(t, vaultkv.ProtectedOperation{Request: config}, []Authorization{
		{"iori_environment:" + config.Target.EnvironmentID, "v_writespec"},
		{"iori_config:" + config.Target.ResourceID, "v_useconfig"},
	})
}

func TestProtectedVaultProofRejectsChangedRequest(t *testing.T) {
	f := newProtectedProofFixture(t)
	op := f.write(t, vaultkv.KindConfig, ioriv1.ConfigService_Update_FullMethodName, 5, 9, false)
	proof, observed := f.signed(t, op)
	for _, tc := range []struct {
		name   string
		change func(*ProtectedToken, *ProtectedProofRequest)
	}{
		{"bearer", func(token *ProtectedToken, _ *ProtectedProofRequest) { token.Digest[0] ^= 1 }},
		{"subject type", func(token *ProtectedToken, _ *ProtectedProofRequest) { token.Actor.SubjectID = "service_account:alice" }},
		{"vault client", func(token *ProtectedToken, _ *ProtectedProofRequest) { token.Actor.ClientID = "other-vault-client" }},
		{"active account", func(token *ProtectedToken, _ *ProtectedProofRequest) { token.Actor.AccountID = "other" }},
		{"issuer", func(token *ProtectedToken, _ *ProtectedProofRequest) { token.Issuer += "/other" }},
		{"audience", func(token *ProtectedToken, _ *ProtectedProofRequest) { token.Audience += "/other" }},
		{"namespace", func(_ *ProtectedToken, req *ProtectedProofRequest) { req.Namespace = "other" }},
		{"method", func(_ *ProtectedToken, req *ProtectedProofRequest) { req.Route.Method = http.MethodGet }},
		{"path", func(_ *ProtectedToken, req *ProtectedProofRequest) { req.Route.Path += "/other" }},
		{"query", func(_ *ProtectedToken, req *ProtectedProofRequest) { req.Route.RawQuery = "version=2" }},
		{"different canonical body", func(_ *ProtectedToken, req *ProtectedProofRequest) {
			req.Body = bytes.ReplaceAll(req.Body, []byte("synthetic-value"), []byte("changed-value"))
		}},
		{"CAS", func(_ *ProtectedToken, req *ProtectedProofRequest) {
			req.Body = bytes.ReplaceAll(req.Body, []byte(`"cas":0`), []byte(`"cas":1`))
		}},
		{"missing CAS", func(_ *ProtectedToken, req *ProtectedProofRequest) {
			req.Body = bytes.ReplaceAll(req.Body, []byte(`"cas":0`), nil)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token, wire := f.token, observed
			tc.change(&token, &wire)
			_, err := f.verifier.Verify(f.now, proof, token, wire)
			if !errors.Is(err, ErrProtectedProof) {
				t.Fatalf("changed request returned %v", err)
			}
		})
	}
	if _, err := f.verifier.Verify(op.Request.Deadline, proof, f.token, observed); !errors.Is(err, ErrProtectedProof) {
		t.Fatalf("expired proof returned %v", err)
	}

	read, wire := f.signed(t, vaultkv.ProtectedOperation{Request: f.request})
	wire.Route.RawQuery = "version=01"
	if _, err := f.verifier.Verify(f.now, read, f.token, wire); !errors.Is(err, ErrProtectedProof) {
		t.Fatalf("noncanonical version returned %v", err)
	}
}

func TestProtectedVaultProofSeparatesKeysAndRejectsInvalidClaims(t *testing.T) {
	f := newProtectedProofFixture(t)
	op := f.write(t, vaultkv.KindConfig, ioriv1.ConfigService_Update_FullMethodName, 5, 9, false)
	raw, observed := f.signed(t, op)
	var claims protectedProofClaims
	proof, ok := jwsv1.DecodeBounded(raw, protectedProofType, maxEvidenceBytes, &claims)
	if !ok || claims.Write == nil || bytes.Contains(proof.Payload, []byte("synthetic-value")) ||
		bytes.Contains(proof.Payload, []byte(taggedSHA256(op.Body))) {
		t.Fatal("signed payload must bind the value only through a separate keyed MAC")
	}
	for _, tc := range []struct {
		name   string
		change func(*protectedProofClaims)
	}{
		{"primary client", func(c *protectedProofClaims) { c.Credential.PrimaryClientID = "unapproved" }},
		{"physical version", func(c *protectedProofClaims) { c.PhysicalVersion = 2 }},
		{"installed profile", func(c *protectedProofClaims) { c.ProfileDigest = taggedSHA256([]byte("other")) }},
		{"scope digest", func(c *protectedProofClaims) { c.ScopeDigest = taggedSHA256([]byte("other")) }},
		{"projection revision", func(c *protectedProofClaims) { c.Projection.Revision = "01" }},
		{"attempt", func(c *protectedProofClaims) { c.JTI = "invalid" }},
		{"window larger than budget", func(c *protectedProofClaims) { c.DeadlineMS = c.StartedAtMS + 3001 }},
		{"proof issued in future", func(c *protectedProofClaims) { c.IssuedAtMS++ }},
		{"intent", func(c *protectedProofClaims) { c.Intent.ID = "other" }},
		{"body key", func(c *protectedProofClaims) { c.Write.KeyID = "different-key" }},
		{"missing write", func(c *protectedProofClaims) { c.Write = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var changed protectedProofClaims
			if _, ok := jwsv1.DecodeBounded(raw, protectedProofType, maxEvidenceBytes, &changed); !ok {
				t.Fatal("cannot decode fixture")
			}
			tc.change(&changed)
			mutated, err := signEd25519(f.signer.key, protectedProofType, changed)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.verifier.Verify(f.now, mutated, f.token, observed); !errors.Is(err, ErrProtectedProof) {
				t.Fatalf("invalid claims returned %v", err)
			}
		})
	}
	parts := strings.Split(raw, ".")
	parts[2] = base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	if _, err := f.verifier.Verify(f.now, strings.Join(parts, "."), f.token, observed); !errors.Is(err, ErrProtectedProof) {
		t.Fatalf("invalid signature returned %v", err)
	}
	wrongType, err := signEd25519(f.signer.key, directMetadataType, claims)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.verifier.Verify(f.now, wrongType, f.token, observed); !errors.Is(err, ErrProtectedProof) {
		t.Fatalf("different evidence type returned %v", err)
	}

	key := f.signer.key
	f.config.BodyKey = key.Key[:ed25519.SeedSize]
	if _, err := NewProtectedProofSigner(f.config, key); !errors.Is(err, errProtectedProofConfig) {
		t.Fatalf("shared signing seed and HMAC key returned %v", err)
	}
	f.config.BodyKey = bytes.Repeat([]byte{9}, sha256.Size)
	verifier, err := NewProtectedProofVerifier(f.config, f.verifier.key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Verify(f.now, raw, f.token, observed); !errors.Is(err, ErrProtectedProof) {
		t.Fatalf("same signing trust with wrong HMAC key returned %v", err)
	}
}

type protectedProofFixture struct {
	config     ProtectedProofConfig
	signer     *ProtectedProofSigner
	verifier   *ProtectedProofVerifier
	projection AppliedProjection
	token      ProtectedToken
	request    vaultkv.GrantRequest
	now        time.Time
}

func newProtectedProofFixture(t *testing.T) protectedProofFixture {
	t.Helper()
	profile, request := directScopeFixture(t)
	profile.AuthMode = vaultkv.AuthProtectedOAuth
	request.Endpoint = vaultkv.Endpoint{Origin: "https://route.example", Namespace: "namespace", KVMount: profile.KVMount, AuthMode: profile.AuthMode}
	now := time.UnixMilli(1796595000456).UTC()
	request.StartedAt, request.Deadline = now.Add(-time.Millisecond), now.Add(2*time.Second)
	request.Access.Actor.AccountID = request.Target.AccountID
	token := ProtectedToken{Actor: request.Access.Actor, Issuer: "https://kaname.example", Audience: profile.VaultAudience, Digest: sha256.Sum256([]byte("fixture-token"))}
	token.Actor.ClientID = "vault-client"
	cfg := ProtectedProofConfig{
		Profile: profile, Endpoint: request.Endpoint, Audience: "iori-vault-route", OAuthIssuer: token.Issuer,
		ClientBindings: map[string]string{request.Access.Actor.ClientID: token.Actor.ClientID},
		BodyKeyID:      "body-key", BodyKey: bytes.Repeat([]byte{7}, sha256.Size),
	}
	key := SigningKey{Issuer: "iori-api", KeyID: "operation-key", Key: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize))}
	signer, err := NewProtectedProofSigner(cfg, key)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewProtectedProofVerifier(cfg, RoleKey{Issuer: key.Issuer, KeyID: key.KeyID, Key: key.Key.Public().(ed25519.PublicKey)})
	if err != nil {
		t.Fatal(err)
	}
	return protectedProofFixture{
		config: cfg, signer: signer, verifier: verifier, token: token, request: request, now: now,
		projection: AppliedProjection{Revision: "23", Digest: taggedSHA256([]byte("applied"))},
	}
}

func (f protectedProofFixture) write(t *testing.T, kind vaultkv.Kind, rpc string, expected, allocated int64, retire bool) vaultkv.ProtectedOperation {
	t.Helper()
	req := f.request
	req.Target.Kind, req.Target.Version = kind, allocated
	if kind == vaultkv.KindSecret {
		req.Target.ResourceID = "ise-0123456789abcdefg"
	}
	req.Access.RPC, req.Access.IntentID, req.Access.ExpectedVersion = rpc, scopeTestOp, expected
	nonce := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 16))
	marker, err := vaultkv.MarkerName(nonce)
	if err != nil {
		t.Fatal(err)
	}
	data := `"` + marker + `":"1"`
	if retire {
		req.Target.RetireOperationID = scopeTestOp
	} else {
		data += `,"key":"synthetic-value"`
	}
	req.Purpose, req.Operation, req.MarkerDigest = vaultkv.PurposeWrite, vaultkv.OperationCASCreate, taggedSHA256([]byte(marker))
	setScopeFixturePath(t, &req)
	return vaultkv.ProtectedOperation{Request: req, Body: []byte(`{"options":{"cas":0},"data":{` + data + `}}`)}
}

func (f protectedProofFixture) signed(t *testing.T, op vaultkv.ProtectedOperation) (string, ProtectedProofRequest) {
	t.Helper()
	proof, err := f.signer.Sign(f.now, op, f.token, f.projection)
	if err != nil {
		t.Fatal(err)
	}
	route, err := vaultkv.CanonicalRoute(op.Request)
	if err != nil {
		t.Fatal(err)
	}
	return proof, ProtectedProofRequest{Route: route, Namespace: op.Request.Endpoint.Namespace, Body: op.Body}
}

func (f protectedProofFixture) roundTrip(t *testing.T, op vaultkv.ProtectedOperation, expected []Authorization) VerifiedProtectedProof {
	t.Helper()
	proof, wire := f.signed(t, op)
	verified, err := f.verifier.Verify(f.now, proof, f.token, wire)
	if err != nil {
		t.Fatal(err)
	}
	if verified.Projection != f.projection || verified.Scope.AttemptID != op.Request.AttemptID ||
		verified.Scope.ClientID != f.token.Actor.ClientID || verified.Scope.SubjectID != f.token.Actor.SubjectID ||
		!verified.ExpiresAt.Equal(op.Request.Deadline) || !slices.Equal(verified.Scope.Authorizations, expected) {
		t.Fatalf("proof changed scope or identity: %+v", verified)
	}
	return verified
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadgrant

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestProofRoundTrip(t *testing.T) {
	now, config, signingKey, roleKey, request := fixture()
	signer, verifier := newPair(t, config, signingKey, roleKey)
	badTime := request
	badTime.Deadline = request.Deadline.Add(time.Nanosecond)
	if _, err := signer.Sign(now, badTime); err != ErrProof {
		t.Fatalf("submillisecond deadline accepted: %v", err)
	}
	clear(signingKey.Key)
	clear(roleKey.Key)

	proof, err := signer.Sign(now, request)
	if err != nil {
		t.Fatal(err)
	}
	const deploymentProofDigest = "c8e2b51b5fe48484b5fe6fec703dcd72b4b008713deec8c6c21cc1b1c98a2df8"
	if digest := fmt.Sprintf("%x", sha256.Sum256([]byte(proof))); digest != deploymentProofDigest {
		t.Fatalf("existing Deployment proof bytes changed: %s", digest)
	}
	var claims proofClaims
	if _, ok := jwsv1.DecodeBounded(proof, "iori-vault-workload-operation+jwt", MaxProofBytes, &claims); !ok {
		t.Fatal("proof does not use the workload operation wire type")
	}
	if claims.Operation != "read" || claims.Reference.Version != "9223372036854775807" {
		t.Fatalf("unexpected operation or exact physical version: %q %q", claims.Operation, claims.Reference.Version)
	}
	got, err := verifier.Verify(now, proof, request.Token)
	if err != nil || !reflect.DeepEqual(got, request) || signer.Endpoint() != config.Endpoint || verifier.Endpoint() != config.Endpoint {
		t.Fatalf("verified request = %#v, error = %v", got, err)
	}
}

func TestProofSignedMetadataDoesNotAuthenticateCredential(t *testing.T) {
	now, config, signingKey, roleKey, request := fixture()
	signer, verifier := newPair(t, config, signingKey, roleKey)
	proof, err := signer.Sign(now, request)
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := verifier.VerifySignedMetadata(now, proof)
	if err != nil || metadata.AttemptID() != request.AttemptID || !metadata.StartedAt().Equal(request.StartedAt) ||
		!metadata.Deadline().Equal(request.Deadline) || metadata.Approval() != request.Approval ||
		metadata.Endpoint() != request.Endpoint || metadata.Reference() != request.Reference ||
		!reflect.DeepEqual(metadata.Keys(), request.Keys) || metadata.ProofDigest() != fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(proof))) {
		t.Fatalf("signed metadata did not preserve the exact operation: %v", err)
	}
	keys := metadata.Keys()
	keys[0] = "different_key"
	if !reflect.DeepEqual(metadata.Keys(), request.Keys) {
		t.Fatal("caller rewrote the verified selected keys")
	}
	shortLease := request.Token
	shortLease.Actor.ExpiresAt = request.Deadline.Add(-time.Nanosecond)
	wrongLevel := request.Token
	wrongLevel.Actor.Level = 1
	for _, token := range []vaultgrant.ProtectedToken{{}, shortLease, wrongLevel} {
		if verified, err := verifier.Verify(now, proof, token); err != ErrProof || !reflect.DeepEqual(verified, Request{}) {
			t.Fatal("signed metadata alone yielded a workload request")
		}
	}
}

func TestDatabaseBindingDigestsInBothProofPhases(t *testing.T) {
	now, config, signing, key, request := fixture()
	signer, verifier := newPair(t, config, signing, key)
	request.DatabaseBindingDigests = []string{digest('1'), digest('2')}
	for _, phase := range []struct {
		operation string
		sign      func(time.Time, Request) (string, error)
		verify    func(time.Time, string, vaultgrant.ProtectedToken) (Request, error)
		metadata  func(time.Time, string) (VerifiedSignedMetadata, error)
	}{
		{readOperation, signer.Sign, verifier.Verify, verifier.VerifySignedMetadata},
		{observeOperation, signer.SignObservation, verifier.VerifyObservation, verifier.VerifyObservationMetadata},
	} {
		t.Run(phase.operation, func(t *testing.T) {
			proof, err := phase.sign(now, request)
			if err != nil {
				t.Fatal(err)
			}
			metadata, err := phase.metadata(now, proof)
			if err != nil || !slices.Equal(metadata.DatabaseBindingDigests(), request.DatabaseBindingDigests) {
				t.Fatalf("the signed metadata lost the full database binding set: %v", err)
			}
			metadata.DatabaseBindingDigests()[0] = digest('3')
			verified, err := phase.verify(now, proof, request.Token)
			if err != nil || !reflect.DeepEqual(verified, request) || !slices.Equal(metadata.DatabaseBindingDigests(), request.DatabaseBindingDigests) {
				t.Fatalf("the verified proof or its defensively copied metadata changed the signed binding set: %v", err)
			}
			for _, pins := range [][]string{{digest('2'), digest('1')}, {digest('1'), digest('1')}, {digest('A')}, {"sha256:wrong"}} {
				invalid := request
				invalid.DatabaseBindingDigests = pins
				if _, err := phase.sign(now, invalid); err != ErrProof {
					t.Fatalf("signer accepted invalid database binding digests %v: %v", pins, err)
				}
				claims := makeClaims(config, signing.Issuer, invalid, now)
				claims.Operation = phase.operation
				bad, err := signProof(signing, claims)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := phase.metadata(now, bad); err != ErrProof {
					t.Fatalf("verifier accepted signed invalid database binding digests %v: %v", pins, err)
				}
			}
			parts := strings.Split(proof, ".")
			encoding := base64.RawURLEncoding
			raw, err := encoding.DecodeString(parts[1])
			if err != nil {
				t.Fatal(err)
			}
			var claims map[string]json.RawMessage
			if err := json.Unmarshal(raw, &claims); err != nil {
				t.Fatal(err)
			}
			for _, invalid := range []string{"null", "[]"} {
				claims["database_binding_digests"] = json.RawMessage(invalid)
				payload, err := canonicalSegment(claims)
				if err != nil {
					t.Fatal(err)
				}
				input := parts[0] + "." + payload
				signed := input + "." + encoding.EncodeToString(ed25519.Sign(signing.Key, []byte(input)))
				if _, err := phase.metadata(now, signed); err != ErrProof {
					t.Fatalf("verifier accepted a present but empty database binding claim %s: %v", invalid, err)
				}
			}
		})
	}
}

func TestProofSignedMetadataRejectsInvalidSignedClaims(t *testing.T) {
	now, config, signingKey, roleKey, request := fixture()
	signer, verifier := newPair(t, config, signingKey, roleKey)
	for _, test := range []struct {
		name string
		edit func(*proofClaims)
	}{
		{"foreign OAuth issuer", func(c *proofClaims) { c.Credential.Issuer = "https://foreign.test" }},
		{"wrong signed workload account", func(c *proofClaims) { c.Credential.AccountID = "other-account" }},
		{"zero credential digest", func(c *proofClaims) { c.Credential.TokenDigest = digest('0') }},
		{"noncanonical credential digest", func(c *proofClaims) { c.Credential.TokenDigest = digest('A') }},
		{"invalid target", func(c *proofClaims) { c.Approval.FenceTargetID = "" }},
		{"wrong profile", func(c *proofClaims) { c.Approval.Scope.ProfileID = "foreign-profile" }},
		{"wrong reference mount", func(c *proofClaims) { c.Reference.Path = "other/data/record" }},
		{"duplicate selected keys", func(c *proofClaims) { c.Keys = []string{"password", "password"} }},
		{"reserved key", func(c *proofClaims) { c.Keys = []string{"_iori_operation_hidden"} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			claims := makeClaims(config, signingKey.Issuer, request, now)
			test.edit(&claims)
			proof, err := signProof(signingKey, claims)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := verifier.VerifySignedMetadata(now, proof); err != ErrProof {
				t.Fatalf("invalid signed metadata accepted: %v", err)
			}
		})
	}
	proof, err := signer.Sign(now, request)
	if err != nil {
		t.Fatal(err)
	}
	separator := strings.LastIndexByte(proof, '.')
	signature, err := base64.RawURLEncoding.DecodeString(proof[separator+1:])
	if err != nil {
		t.Fatal(err)
	}
	signature[0] ^= 1
	tampered := proof[:separator+1] + base64.RawURLEncoding.EncodeToString(signature)
	if _, err := verifier.VerifySignedMetadata(now, tampered); err != ErrProof {
		t.Fatalf("tampered signature accepted: %v", err)
	}
}

func TestProofRejectsInvalidRequest(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Request)
	}{
		{"wrong installation", func(r *Request) { r.Approval.Scope.InstallationID = "other" }},
		{"wrong cluster", func(r *Request) { r.Approval.Scope.ClusterID = "other" }},
		{"non-DNS tenant namespace", func(r *Request) { r.Approval.Scope.AccountID, r.Token.Actor.AccountID = "Bad.Tenant", "Bad.Tenant" }},
		{"invalid workload service account", func(r *Request) { r.Approval.Scope.ApplicationID = "default" }},
		{"invalid pod name", func(r *Request) { r.Approval.Query.PodName = "other_pod" }},
		{"missing pod UID", func(r *Request) { r.Approval.Query.PodUID = "" }},
		{"missing immediate owner UID", func(r *Request) { r.Approval.PodOwnerUID = "" }},
		{"missing root owner UID", func(r *Request) { r.Approval.RootControllerUID = "" }},
		{"wrong profile", func(r *Request) { r.Approval.Scope.ProfileID = "other" }},
		{"wrong profile digest", func(r *Request) { r.Approval.Scope.ProfileDigest = digest('b') }},
		{"disagreeing launch plan", func(r *Request) { r.Approval.Query.LaunchPlanDigest = digest('c') }},
		{"invalid material digest", func(r *Request) { r.Approval.Query.MaterialDigest = "other" }},
		{"invalid target digest", func(r *Request) { r.Approval.ProtectedTargetsDigest = "other" }},
		{"invalid fence inventory", func(r *Request) { r.Approval.FenceInventoryDigest = "other" }},
		{"invalid generation", func(r *Request) { r.Approval.Scope.AssignmentGeneration = "01" }},
		{"invalid revision", func(r *Request) { r.Approval.Scope.Revision = "0" }},
		{"wrong Vault namespace", func(r *Request) { r.Approval.Scope.VaultNamespace = "other" }},
		{"invalid applied revision", func(r *Request) { r.Approval.Projection.Revision = "-1" }},
		{"invalid applied digest", func(r *Request) { r.Approval.Projection.Digest = "other" }},
		{"primary audience", func(r *Request) { r.Token.Audience = "https://iori.test" }},
		{"wrong issuer", func(r *Request) { r.Token.Issuer = "https://other.test" }},
		{"wrong tenant", func(r *Request) { r.Token.Actor.AccountID = "other" }},
		{"wrong client", func(r *Request) { r.Token.Actor.ClientID = "other" }},
		{"human actor", func(r *Request) { r.Token.Actor.SubjectID = "user:" + r.Approval.ServiceAccountID }},
		{"different service account", func(r *Request) { r.Token.Actor.SubjectID = "service_account:other" }},
		{"wrong actor assurance", func(r *Request) { r.Token.Actor.Level = 1 }},
		{"wrong KV mount", func(r *Request) { r.Reference.Path = "different/data/record" }},
		{"metadata path", func(r *Request) { r.Reference.Path = "kv/metadata/record" }},
		{"encoded path", func(r *Request) { r.Reference.Path = "kv/data/%72ecord" }},
		{"path traversal", func(r *Request) { r.Reference.Path = "kv/data/../record" }},
		{"noncanonical version", func(r *Request) { r.Reference.Version = "01" }},
		{"zero version", func(r *Request) { r.Reference.Version = "0" }},
		{"version overflow", func(r *Request) { r.Reference.Version = "9223372036854775808" }},
		{"no selected keys", func(r *Request) { r.Keys = nil }},
		{"unsorted keys", func(r *Request) { r.Keys = []string{"username", "password"} }},
		{"duplicate keys", func(r *Request) { r.Keys = []string{"username", "username"} }},
		{"reserved key", func(r *Request) { r.Keys = []string{"_iori_operation_hidden"} }},
		{"invalid attempt ID", func(r *Request) { r.AttemptID = "request" }},
		{"window too long", func(r *Request) { r.Deadline = r.StartedAt.Add(vaultkv.MaxOperationTime + time.Millisecond) }},
		{"too short token lease", func(r *Request) { r.Token.Actor.ExpiresAt = r.Deadline.Add(-time.Millisecond) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			now, config, signingKey, roleKey, request := fixture()
			signer, verifier := newPair(t, config, signingKey, roleKey)
			test.mutate(&request)
			if _, err := signer.Sign(now, request); err != ErrProof {
				t.Fatalf("invalid signing request: %v", err)
			}

			proof, err := signProof(signingKey, makeClaims(config, signingKey.Issuer, request, now))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := verifier.Verify(now, proof, request.Token); err != ErrProof {
				t.Fatalf("invalid verified request: %v", err)
			}
		})
	}
}

func TestProofRejectsDifferentRequestedEndpoint(t *testing.T) {
	now, config, signingKey, roleKey, request := fixture()
	signer, _ := newPair(t, config, signingKey, roleKey)
	for _, test := range []struct {
		name string
		edit func(*vaultkv.Endpoint)
	}{
		{"missing", func(e *vaultkv.Endpoint) { *e = vaultkv.Endpoint{} }},
		{"origin", func(e *vaultkv.Endpoint) { e.Origin = "https://other.test" }},
		{"namespace", func(e *vaultkv.Endpoint) { e.Namespace = "other" }},
		{"mount", func(e *vaultkv.Endpoint) { e.KVMount = "other" }},
		{"authentication mode", func(e *vaultkv.Endpoint) { e.AuthMode = vaultkv.AuthKanameJWT }},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := request
			test.edit(&changed.Endpoint)
			if _, err := signer.Sign(now, changed); err != ErrProof {
				t.Fatalf("wrong requested endpoint accepted: %v", err)
			}
		})
	}
}

func TestProofRejectsChangedTrustAndCredential(t *testing.T) {
	now, config, signingKey, roleKey, request := fixture()
	request.Reference.Path = "kv/data/data/record"
	signer, verifier := newPair(t, config, signingKey, roleKey)
	proof, err := signer.Sign(now, request)
	if err != nil {
		t.Fatal(err)
	}

	for _, field := range []struct {
		name   string
		mutate func(*Config, *vaultgrant.RoleKey)
	}{
		{"audience", func(c *Config, _ *vaultgrant.RoleKey) { c.Audience = "other-verifier" }},
		{"origin", func(c *Config, _ *vaultgrant.RoleKey) { c.Endpoint.Origin = "https://other.test" }},
		{"namespace", func(c *Config, _ *vaultgrant.RoleKey) { c.Endpoint.Namespace = "other" }},
		{"overlapping mount", func(c *Config, _ *vaultgrant.RoleKey) { c.Endpoint.KVMount = "kv/data" }},
		{"issuer", func(_ *Config, k *vaultgrant.RoleKey) { k.Issuer = "other-issuer" }},
		{"key ID", func(_ *Config, k *vaultgrant.RoleKey) { k.KeyID = "other-key" }},
		{"key", func(_ *Config, k *vaultgrant.RoleKey) {
			seed := sha256.Sum256([]byte("foreign-key"))
			k.Key = ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)
		}},
	} {
		t.Run(field.name, func(t *testing.T) {
			otherConfig, otherKey := config, roleKey
			field.mutate(&otherConfig, &otherKey)
			other, err := NewVerifier(otherConfig, otherKey)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := other.Verify(now, proof, request.Token); err != ErrProof {
				t.Fatalf("wrong installed trust accepted: %v", err)
			}
			if _, err := other.VerifySignedMetadata(now, proof); err != ErrProof {
				t.Fatalf("signed metadata accepted for wrong installed trust: %v", err)
			}
		})
	}
	tampered := request.Token
	tampered.Digest = sha256.Sum256([]byte("different token for same actor"))
	if _, err := verifier.Verify(now, proof, tampered); err != ErrProof {
		t.Fatalf("different original bearer accepted: %v", err)
	}
	for _, observedAt := range []time.Time{now.Add(-time.Nanosecond), request.Deadline, request.Deadline.Add(time.Second)} {
		if _, err := verifier.Verify(observedAt, proof, request.Token); err != ErrProof {
			t.Fatalf("proof accepted at %s: %v", observedAt, err)
		}
		if _, err := verifier.VerifySignedMetadata(observedAt, proof); err != ErrProof {
			t.Fatalf("signed metadata accepted at %s: %v", observedAt, err)
		}
	}
}

func TestProofRejectsForeignTypeNonCanonicalAndUnknownClaims(t *testing.T) {
	now, config, signingKey, roleKey, request := fixture()
	signer, verifier := newPair(t, config, signingKey, roleKey)
	proof, err := signer.Sign(now, request)
	if err != nil {
		t.Fatal(err)
	}
	header, remainder, _ := strings.Cut(proof, ".")
	payload, _, _ := strings.Cut(remainder, ".")
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		t.Fatal(err)
	}

	var wire map[string]any
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	wire["approval"].(map[string]any)["unknown"] = true
	unknown, err := canonicalSegment(wire)
	if err != nil {
		t.Fatal(err)
	}
	delete(wire["approval"].(map[string]any), "unknown")
	wire["operation"] = "delete"
	deleteProof, err := canonicalSegment(wire)
	if err != nil {
		t.Fatal(err)
	}

	foreign, err := canonicalSegment(proofHeader{Algorithm: "Ed25519", KeyID: signingKey.KeyID, Type: "iori-vault-operation+jwt"})
	if err != nil {
		t.Fatal(err)
	}
	for name, input := range map[string]string{
		"foreign type":      foreign + "." + payload,
		"noncanonical":      header + "." + base64.RawURLEncoding.EncodeToString(append(raw, ' ')),
		"unknown nested":    header + "." + unknown,
		"nonread operation": header + "." + deleteProof,
	} {
		t.Run(name, func(t *testing.T) {
			forged := input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(signingKey.Key, []byte(input)))
			if _, err := verifier.Verify(now, forged, request.Token); err != ErrProof {
				t.Fatalf("unsupported wire accepted: %v", err)
			}
			if _, err := verifier.VerifySignedMetadata(now, forged); err != ErrProof {
				t.Fatalf("signed metadata accepted unsupported wire: %v", err)
			}
		})
	}
}

func TestProofAllowsAllSelectedKeysAndLongReference(t *testing.T) {
	now, config, signingKey, roleKey, request := fixture()
	repeated := strings.Repeat("x", 128)
	config.InstallationID, config.ClusterID, config.ProfileID = repeated, repeated, repeated
	config.Audience, signingKey.Issuer = strings.Repeat("a", 256), strings.Repeat("b", 256)
	roleKey.Issuer, signingKey.KeyID, roleKey.KeyID = signingKey.Issuer, repeated, repeated
	config.OAuthIssuer, config.VaultAudience = strings.Repeat("c", 1024), strings.Repeat("d", 1024)
	request.Approval.ProfileTokenAudience = strings.Repeat("e", 1024)
	config.Endpoint.Namespace = repeated + "/" + strings.Repeat("x", 126)
	config.Endpoint.Origin = "https://" + strings.Repeat(strings.Repeat("z", 62)+".", 3) + strings.Repeat("z", 62)
	request.Endpoint = config.Endpoint
	request.Approval.Scope.InstallationID, request.Approval.Scope.ClusterID = config.InstallationID, config.ClusterID
	request.Approval.Scope.ProfileID, request.Approval.Query.ProfileID = config.ProfileID, config.ProfileID
	request.Approval.Scope.ProjectID, request.Approval.Scope.ComponentID = repeated, repeated
	request.Approval.Scope.AccountID = strings.Repeat("x", 63)
	request.Approval.Scope.VaultNamespace = config.Endpoint.Namespace
	request.Approval.Query.PodName = strings.Repeat(strings.Repeat("x", 62)+".", 3) + strings.Repeat("x", 62)
	request.Approval.FenceTargetID = repeated
	request.Approval.ServiceAccountID, request.Approval.ClientID = repeated, repeated
	request.Approval.VaultAudience = config.VaultAudience
	request.Token.Issuer, request.Token.Audience = config.OAuthIssuer, config.VaultAudience
	request.Token.Actor.SubjectID = "service_account:" + request.Approval.ServiceAccountID
	request.Token.Actor.AccountID, request.Token.Actor.ClientID = request.Approval.Scope.AccountID, repeated
	request.Reference.Path = "kv/data/" + strings.Repeat(repeated+"/", 15) + strings.Repeat("p", 105)
	request.Keys = make([]string, 32)
	for index := range request.Keys {
		request.Keys[index] = fmt.Sprintf("%02d%s", index, strings.Repeat("k", 126))
	}

	signer, verifier := newPair(t, config, signingKey, roleKey)
	proof, err := signer.Sign(now, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Verify(now, proof, request.Token); err != nil {
		t.Fatalf("valid proof with a full selection of keys rejected: %v", err)
	}
}

func newPair(t *testing.T, config Config, signingKey vaultgrant.SigningKey, roleKey vaultgrant.RoleKey) (*Signer, *Verifier) {
	t.Helper()
	signer, err := NewSigner(config, signingKey)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewVerifier(config, roleKey)
	if err != nil {
		t.Fatal(err)
	}
	return signer, verifier
}

func fixture() (time.Time, Config, vaultgrant.SigningKey, vaultgrant.RoleKey, Request) {
	now := time.Date(2026, 12, 7, 12, 30, 0, 0, time.UTC)
	seed := sha256.Sum256([]byte("fixture signing key"))
	private := ed25519.NewKeyFromSeed(seed[:])
	key := private.Public().(ed25519.PublicKey)
	signingKey := vaultgrant.SigningKey{Issuer: "https://workload.test", KeyID: "signing-key", Key: private}
	roleKey := vaultgrant.RoleKey{Issuer: signingKey.Issuer, KeyID: signingKey.KeyID, Key: key}
	config := Config{
		InstallationID: "install-a", ClusterID: "cluster-a", ProfileID: "profile-a", ProfileDigest: digest('a'),
		Audience: "https://guard.test", OAuthIssuer: "https://kaname.test", VaultAudience: "https://vault.test",
		Endpoint: vaultkv.Endpoint{Origin: "https://vault.test", Namespace: "site-a", KVMount: "kv", AuthMode: vaultkv.AuthProtectedOAuth},
	}
	request := Request{
		AttemptID: uid("1"), StartedAt: now.Add(-time.Millisecond), Deadline: now.Add(time.Second),
		Approval: Approval{
			Query: ApprovalQuery{PodName: "worker-5fd.cluster", PodUID: uid("2"), ProfileID: config.ProfileID,
				LaunchPlanDigest: digest('b'), MaterialDigest: digest('c')},
			Scope: workloaddelivery.Scope{
				InstallationID: config.InstallationID, ClusterID: config.ClusterID,
				AccountID: "account-a", ProjectID: "project-a", ApplicationID: "iap-0123456789abcdefg",
				EnvironmentID: "ien-0123456789abcdefg", ComponentID: "web", NamespaceUID: uid("3"), ServiceAccountUID: uid("4"),
				ProfileID: config.ProfileID, ProfileDigest: config.ProfileDigest, LaunchPlanDigest: digest('b'),
				VaultNamespace: config.Endpoint.Namespace, AssignmentGeneration: "2", Revision: "3",
			},
			AuditID: uid("5"), PodOwnerUID: uid("6"), RootControllerUID: uid("7"),
			FenceTargetID: "owner-a", ProtectedTargetsDigest: digest('d'), FenceInventoryDigest: digest('e'), ACLDigest: digest('f'),
			Projection:           vaultgrant.AppliedProjection{Revision: "4", Digest: digest('0')},
			ProfileTokenAudience: "https://workload.test/profiles/profile-a", VaultAudience: config.VaultAudience,
			ServiceAccountID: "sva-a", ClientID: "federation-key-a",
		},
		Endpoint:  config.Endpoint,
		Reference: workloaddelivery.Reference{Path: "kv/data/db/record", Version: "9223372036854775807"},
		Keys:      []string{"password", "username"},
		Token: vaultgrant.ProtectedToken{
			Actor:  access.Actor{SubjectID: "service_account:sva-a", ClientID: "federation-key-a", AccountID: "account-a", ExpiresAt: now.Add(time.Minute)},
			Issuer: config.OAuthIssuer, Audience: config.VaultAudience, Digest: sha256.Sum256([]byte("authenticated original native token")),
		},
	}
	return now, config, signingKey, roleKey, request
}

func uid(last string) string       { return "00000000-0000-4000-8000-00000000000" + last }
func digest(character byte) string { return "sha256:" + strings.Repeat(string(character), 64) }

func TestDeploymentObservationCannotAuthorizeAnyRead(t *testing.T) {
	now, config, signing, key, req := fixture()
	signer, verifier := newPair(t, config, signing, key)
	opening, err := signer.SignObservation(now, req)
	if err != nil {
		t.Fatal(err)
	}
	read, err := signer.Sign(now, req)
	if err != nil {
		t.Fatal(err)
	}
	var claims proofClaims
	if _, ok := jwsv1.DecodeBounded(opening, "iori-vault-workload-observation+jwt", MaxProofBytes, &claims); !ok || claims.Operation != "observe" {
		t.Fatal("observation must identify its purpose in both the signed header and payload")
	}
	if result, err := verifier.VerifyObservation(now, opening, req.Token); err != nil || !reflect.DeepEqual(result, req) {
		t.Fatal("opening did not preserve the authorized operation")
	}
	if _, err := verifier.Verify(now, opening, req.Token); err != ErrProof {
		t.Fatal("opening accepted for a read")
	}
	if _, err := verifier.VerifySignedMetadata(now, opening); err != ErrProof {
		t.Fatal("opening accepted by a read observer")
	}
	if _, err := verifier.VerifyObservation(now, read, req.Token); err != ErrProof {
		t.Fatal("read accepted as opening")
	}
	if _, err := verifier.VerifyObservationMetadata(now, read); err != ErrProof {
		t.Fatal("read selected an opening scope")
	}
	job := jobProofRequest(req)
	config.JobTargetID = job.Approval.Job.TargetID
	jobSigner, jobVerifier := newPair(t, config, signing, key)
	if _, err := jobSigner.SignObservation(now, job); err != ErrProof {
		t.Fatal("Job signed a Deployment observation")
	}
	if _, err := jobVerifier.VerifyObservationMetadata(now, opening); err != ErrProof {
		t.Fatal("Job accepted a Deployment observation")
	}
}

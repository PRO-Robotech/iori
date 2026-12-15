// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package regproof_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/regproof"
	"github.com/gowebpki/jcs"
)

const fixtureProfile = "installed-provisioner"

type registrationVector struct {
	Kind       string          `json:"kind"`
	CompactJWS string          `json:"compactJws"`
	Header     json.RawMessage `json:"header"`
	Payload    json.RawMessage `json:"payload"`
	PublicJWK  struct {
		Kty, Crv, Alg, Kid, X string
	} `json:"publicJwk"`
}

type fixture struct {
	vector  registrationVector
	attempt regproof.Attempt
	key     regproof.TrustedKey
	now     time.Time
}

func publishedRegistration(t *testing.T) fixture {
	t.Helper()
	raw, err := os.ReadFile("../../docs/product/production/attestation-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		VerificationTime int64                `json:"verificationTime"`
		Vectors          []registrationVector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, vector := range vectors.Vectors {
		if vector.Kind != "registration" {
			continue
		}
		jwk := vector.PublicJWK
		if jwk.Kty != "OKP" || jwk.Crv != "Ed25519" || jwk.Alg != "Ed25519" {
			t.Fatal("published key does not use the registration profile")
		}
		public, err := base64.RawURLEncoding.Strict().DecodeString(jwk.X)
		if err != nil {
			t.Fatal(err)
		}
		address := regproof.Address{
			AccountID: "acc_example", ProjectID: "prj_example",
			ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-123456789abcdefgh",
		}
		return fixture{
			vector: vector,
			attempt: regproof.Attempt{
				Kind: regproof.Environment, ResourceID: address.EnvironmentID,
				CatalogRevision: "catalog-fixture-1", ActiveCatalogRevision: "catalog-fixture-1",
				Reservation: address, CreatedAt: time.Date(2026, 11, 27, 10, 50, 0, 123, time.UTC),
				ProvisionerProfile: fixtureProfile,
			},
			key: regproof.TrustedKey{
				Issuer: "provisioner-fixture", KeyID: jwk.Kid, PublicKey: public,
				Scopes: []regproof.Scope{
					{Kind: regproof.Environment, AccountID: address.AccountID, ProjectID: address.ProjectID, ProvisionerProfile: fixtureProfile},
				},
			},
			now: time.Unix(vectors.VerificationTime, 0),
		}
	}
	t.Fatal("published registration vector is missing")
	return fixture{}
}

func (f fixture) verifier(t *testing.T) *regproof.Verifier {
	t.Helper()
	verifier, err := regproof.NewVerifier("iori-fixture", []regproof.TrustedKey{f.key})
	if err != nil {
		t.Fatal(err)
	}
	return verifier
}

func TestPublishedRegistrationVector(t *testing.T) {
	f := publishedRegistration(t)
	got, err := f.verifier(t).Verify(f.vector.CompactJWS, f.now, f.attempt)
	if err != nil {
		t.Fatal(err)
	}
	canonicalPayload, err := jcs.Transform(f.vector.Payload)
	if err != nil {
		t.Fatal(err)
	}
	want := regproof.Verified{
		Issuer: "provisioner-fixture", KeyID: "prov-fixture-1", JTI: "160d2972-9cc1-4cb8-a2cf-167b24ef4b3f",
		ClaimsDigest: sha256.Sum256(canonicalPayload),
		ExpiresAt:    time.Date(2026, time.November, 27, 11, 3, 0, 0, time.UTC),
	}
	if got != want {
		t.Fatalf("verified identity = %+v, want %+v", got, want)
	}
}

func TestApplicationRegistrationProof(t *testing.T) {
	f := publishedRegistration(t)
	f.attempt.Kind = regproof.Application
	f.attempt.ResourceID = f.attempt.Reservation.ApplicationID
	f.attempt.Reservation.EnvironmentID = ""
	f.key.Scopes[0].Kind = regproof.Application
	payload := jsonFields(t, f.vector.Payload)
	payload["kind"] = "application"
	payload["object"] = "iori_application:" + f.attempt.ResourceID
	payload["ancestors"] = []string{"project:prj_example", "account:acc_example"}
	delete(payload["address"].(map[string]any), "environmentId")
	header := canonicalJSON(t, jsonFields(t, f.vector.Header))
	proof := signFixture(t, header, canonicalJSON(t, payload))
	verifier := f.verifier(t)
	if _, err := verifier.Verify(proof, f.now, f.attempt); err != nil {
		t.Fatal(err)
	}

	payload["address"].(map[string]any)["environmentId"] = ""
	reject(t, verifier, signFixture(t, header, canonicalJSON(t, payload)), f,
		regproof.ErrEvidenceInvalid, "registrationProof.address")
}

func TestRejectsInvalidRegistrationEvidence(t *testing.T) {
	f := publishedRegistration(t)
	verifier := f.verifier(t)
	header := canonicalJSON(t, jsonFields(t, f.vector.Header))
	payload := canonicalJSON(t, jsonFields(t, f.vector.Payload))
	if regenerated := signFixture(t, header, payload); regenerated != f.vector.CompactJWS {
		t.Fatal("signing fixture does not reproduce the published proof")
	}
	signatureEncoding := base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	badSignature := f.vector.CompactJWS[:strings.LastIndexByte(f.vector.CompactJWS, '.')+1] + signatureEncoding
	const base64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := len(f.vector.CompactJWS) - 1
	unusedBit := strings.IndexByte(base64Alphabet, f.vector.CompactJWS[last]) ^ 1
	aliasedSignature := f.vector.CompactJWS[:last] + string(base64Alphabet[unusedBit])
	caseAlias := jsonFields(t, []byte(header))
	caseAlias["Kid"] = caseAlias["kid"]
	delete(caseAlias, "kid")

	tests := []struct {
		name, field string
		proof       string
	}{
		{"signature", "registrationProof", badSignature},
		{"nonzero unused base64 bit", "registrationProof", aliasedSignature},
		{"padded segment", "registrationProof", f.vector.CompactJWS + "="},
		{"newline in segment", "registrationProof", f.vector.CompactJWS + "\n"},
		{"wrong segment count", "registrationProof", f.vector.CompactJWS + ".extra"},
		{"noncanonical header", "registrationProof", signFixture(t, header+" ", payload)},
		{"noncanonical payload", "registrationProof", signFixture(t, header, " "+payload)},
		{"duplicate header", "registrationProof", signFixture(t, `{"alg":"Ed25519",`+header[1:], payload)},
		{"duplicate nested field", "registrationProof", signFixture(t, header, strings.Replace(payload, `"address":{`, `"address":{"accountId":"acc_example",`, 1))},
		{"unknown header field", "registrationProof", signFixture(t, setJSONField(t, header, "jku", "https://keys.example"), payload)},
		{"unknown payload field", "registrationProof", signFixture(t, header, setJSONField(t, payload, "modelDigest", "unexpected"))},
		{"case alias", "registrationProof", signFixture(t, canonicalJSON(t, caseAlias), payload)},
		{"wrong algorithm", "registrationProof", signFixture(t, setJSONField(t, header, "alg", "EdDSA"), payload)},
		{"wrong type", "registrationProof", signFixture(t, setJSONField(t, header, "typ", "iori-fence+jwt"), payload)},
		{"unknown key", "registrationProof", signFixture(t, setJSONField(t, header, "kid", "other-key"), payload)},
		{"wrong issuer for known key", "registrationProof", signFixture(t, header, setJSONField(t, payload, "iss", "other-issuer"))},
		{"wrong version", "registrationProof", signFixture(t, header, setJSONField(t, payload, "sv", 2))},
		{"wrong audience", "registrationProof", signFixture(t, header, setJSONField(t, payload, "aud", "other-installation"))},
		{"array audience", "registrationProof", signFixture(t, header, setJSONField(t, payload, "aud", []string{"iori-fixture"}))},
		{"null epoch", "registrationProof", signFixture(t, header, setJSONField(t, payload, "iat", nil))},
		{"unsafe epoch integer", "registrationProof.iat", signFixture(t, header, setJSONField(t, payload, "iat", int64(1)<<53))},
		{"wrong proof id format", "registrationProof.jti", signFixture(t, header, setJSONField(t, payload, "jti", "160d2972-9cc1-3cb8-a2cf-167b24ef4b3f"))},
		{"wrong result", "registrationProof.registerResult", signFixture(t, header, setJSONField(t, payload, "registerResult", "pending"))},
		{"wrong target", "registrationProof.object", signFixture(t, header, setJSONField(t, payload, "object", "iori_environment:ien-023456789abcdefgh"))},
		{"ancestor order", "registrationProof.ancestors", signFixture(t, header, setJSONField(t, payload, "ancestors", []string{"project:prj_example", "iori_application:iap-0123456789abcdefg", "account:acc_example"}))},
		{"duplicate ancestor", "registrationProof.ancestors", signFixture(t, header, setJSONField(t, payload, "ancestors", []string{"iori_application:iap-0123456789abcdefg", "project:prj_example", "project:prj_example"}))},
		{"request catalog mismatch", "registrationProof.catalogRevision", signFixture(t, header, setJSONField(t, payload, "catalogRevision", "catalog-fixture-2"))},
		{"fractional source version", "registrationProof.sourceVersion", signFixture(t, header, setJSONField(t, payload, "sourceVersion", "2026-11-27T10:50:00.1Z"))},
		{"offset source version", "registrationProof.sourceVersion", signFixture(t, header, setJSONField(t, payload, "sourceVersion", "2026-11-27T13:50:00+03:00"))},
		{"impossible source date", "registrationProof.sourceVersion", signFixture(t, header, setJSONField(t, payload, "sourceVersion", "2026-11-31T10:50:00Z"))},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			reject(t, verifier, test.proof, f, regproof.ErrEvidenceInvalid, test.field)
		})
	}
}

func TestRejectsOutOfScopeSigner(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*regproof.Scope)
	}{
		{"kind", func(s *regproof.Scope) { s.Kind = regproof.Application }},
		{"account", func(s *regproof.Scope) { s.AccountID = "acc_other" }},
		{"project", func(s *regproof.Scope) { s.ProjectID = "prj_other" }},
		{"installed provisioner profile", func(s *regproof.Scope) { s.ProvisionerProfile = "other-provisioner" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := publishedRegistration(t)
			test.change(&f.key.Scopes[0])
			reject(t, f.verifier(t), f.vector.CompactJWS, f, regproof.ErrEvidenceInvalid, "registrationProof")
		})
	}
}

func TestRejectsRegistrationProofForDifferentRequestTarget(t *testing.T) {
	f := publishedRegistration(t)
	f.attempt.ResourceID = "ien-023456789abcdefgh"
	reject(t, f.verifier(t), f.vector.CompactJWS, f, regproof.ErrEvidenceInvalid, "registrationProof.address")
}

func TestRejectsSignerWithoutScopeForReservation(t *testing.T) {
	f := publishedRegistration(t)
	f.attempt.Reservation.ProjectID = "prj_other"
	reject(t, f.verifier(t), f.vector.CompactJWS, f, regproof.ErrEvidenceInvalid, "registrationProof")
}

func TestLiveProjectProofRequiresExactAuthorizedReservation(t *testing.T) {
	f := publishedRegistration(t)
	expected, err := f.verifier(t).Verify(f.vector.CompactJWS, f.now, f.attempt)
	if err != nil {
		t.Fatal(err)
	}
	f.key.Scopes = nil
	f.key.LiveProject = &regproof.LiveProjectTrust{ProvisionerProfile: fixtureProfile, Kinds: []regproof.Kind{regproof.Environment}}
	verifier := f.verifier(t)
	f.key.LiveProject.Kinds[0] = regproof.Application
	f.key.LiveProject.ProvisionerProfile = "changed-after-installation"
	reject(t, verifier, f.vector.CompactJWS, f, regproof.ErrEvidenceInvalid, "registrationProof")

	if profiles := verifier.LiveProjectProfiles(); len(profiles) != 1 || profiles[0] != fixtureProfile {
		t.Fatalf("installed live provisioner profiles = %v", profiles)
	}
	for _, tc := range []struct {
		name   string
		change func(*regproof.Attempt)
	}{
		{"other provisioner", func(a *regproof.Attempt) { a.ProvisionerProfile = "other-provisioner" }},
		{"other account", func(a *regproof.Attempt) { a.Reservation.AccountID = "acc_other" }},
		{"other project", func(a *regproof.Attempt) { a.Reservation.ProjectID = "prj_other" }},
		{"other application", func(a *regproof.Attempt) { a.Reservation.ApplicationID = "iap-1123456789abcdefg" }},
		{"other source version", func(a *regproof.Attempt) { a.CreatedAt = a.CreatedAt.Add(time.Second) }},
		{"other catalog", func(a *regproof.Attempt) { a.ActiveCatalogRevision = "previous-catalog" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attempt := f.attempt
			tc.change(&attempt)
			if _, err := verifier.VerifyForConfirmation(f.vector.CompactJWS, f.now, attempt, func(regproof.Attempt) error {
				t.Fatal("a mismatched proof cannot request live authorization")
				return nil
			}); err == nil {
				t.Fatal("mismatched proof accepted")
			}
		})
	}
	denied := errors.New("authorization denied")
	got, err := verifier.VerifyForConfirmation(f.vector.CompactJWS, f.now, f.attempt, func(regproof.Attempt) error {
		return denied
	})
	if !errors.Is(err, denied) || got != (regproof.Verified{}) {
		t.Fatalf("live authorization denial = %+v, %v", got, err)
	}
	var checked bool
	got, err = verifier.VerifyForConfirmation(f.vector.CompactJWS, f.now, f.attempt, func(attempt regproof.Attempt) error {
		checked = true
		if attempt != f.attempt {
			t.Fatalf("authorization received a different attempt: %+v", attempt)
		}
		return nil
	})
	if err != nil || !checked || got != expected {
		t.Fatalf("live confirmed evidence = %+v, %v", got, err)
	}
}

func TestLiveProjectTrustCannotReuseStaticScopeOrKey(t *testing.T) {
	f := publishedRegistration(t)
	live := f.key
	live.LiveProject = &regproof.LiveProjectTrust{ProvisionerProfile: fixtureProfile, Kinds: []regproof.Kind{regproof.Environment}}
	if _, err := regproof.NewVerifier("iori-fixture", []regproof.TrustedKey{live}); err == nil {
		t.Fatal("combined live and static trust accepted")
	}
	live.Scopes = nil
	live.KeyID = "live-profile-key"
	for _, keys := range [][]regproof.TrustedKey{{f.key, live}, {live, f.key}} {
		if _, err := regproof.NewVerifier("iori-fixture", keys); err == nil {
			t.Fatal("live verifier accepted key material used by a static registration key")
		}
	}
	live.LiveProject.Kinds = []regproof.Kind{regproof.Environment, regproof.Environment}
	if _, err := regproof.NewVerifier("iori-fixture", []regproof.TrustedKey{live}); err == nil {
		t.Fatal("duplicate live registration kind accepted")
	}
}

func TestRejectsOtherTenantWithSignerTrustedInBothScopes(t *testing.T) {
	for _, test := range []struct {
		name      string
		accountID string
		projectID string
	}{
		{"account", "acc_other", "prj_example"},
		{"project", "acc_example", "prj_other"},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := publishedRegistration(t)
			secondScope := f.key.Scopes[0]
			secondScope.AccountID, secondScope.ProjectID = test.accountID, test.projectID
			f.key.Scopes = append(f.key.Scopes, secondScope)
			f.attempt.Reservation.AccountID = test.accountID
			f.attempt.Reservation.ProjectID = test.projectID
			reject(t, f.verifier(t), f.vector.CompactJWS, f, regproof.ErrEvidenceInvalid, "registrationProof.address")
		})
	}
}

func TestRejectsConflictWithCurrentRegistration(t *testing.T) {
	for _, test := range []struct {
		name, field string
		change      func(*fixture, map[string]any)
	}{
		{"canonical application parent", "registrationProof.address", func(f *fixture, _ map[string]any) {
			f.attempt.Reservation.ApplicationID = "iap-1123456789abcdefg"
		}},
		{"signed ancestry value", "registrationProof.ancestors", func(_ *fixture, payload map[string]any) {
			payload["ancestors"].([]any)[2] = "account:acc_other"
		}},
		{"old registration timestamp", "registrationProof.sourceVersion", func(f *fixture, _ map[string]any) {
			f.attempt.CreatedAt = f.attempt.CreatedAt.Add(time.Second)
		}},
		{"old published catalog", "registrationProof.catalogRevision", func(f *fixture, _ map[string]any) {
			f.attempt.ActiveCatalogRevision = "catalog-fixture-2"
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := publishedRegistration(t)
			payload := jsonFields(t, f.vector.Payload)
			test.change(&f, payload)
			proof := signFixture(t, canonicalJSON(t, jsonFields(t, f.vector.Header)), canonicalJSON(t, payload))
			reject(t, f.verifier(t), proof, f, regproof.ErrProvisioningIncomplete, test.field)
		})
	}
}

func TestRegistrationValidityWindow(t *testing.T) {
	f := publishedRegistration(t)
	verifier := f.verifier(t)
	header := canonicalJSON(t, jsonFields(t, f.vector.Header))
	now := f.now.Unix()
	for _, test := range []struct {
		name, badField string
		iat, exp       int64
	}{
		{"five seconds ahead", "", now + 5, now + 65},
		{"six seconds ahead", "registrationProof.iat", now + 6, now + 65},
		{"one second from expiry", "", now - 5, now + 1},
		{"at expiry", "registrationProof.exp", now - 5, now},
		{"five minute TTL", "", now, now + 300},
		{"too long TTL", "registrationProof.exp", now, now + 301},
		{"zero lifetime", "registrationProof.exp", now, now},
		{"before epoch", "registrationProof.iat", -1, now + 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			payload := jsonFields(t, f.vector.Payload)
			payload["iat"], payload["exp"] = test.iat, test.exp
			proof := signFixture(t, header, canonicalJSON(t, payload))
			if test.badField != "" {
				reject(t, verifier, proof, f, regproof.ErrEvidenceInvalid, test.badField)
				return
			}
			if _, err := verifier.Verify(proof, f.now, f.attempt); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestVerifierSnapshotsTrustedKeyMaterial(t *testing.T) {
	f := publishedRegistration(t)
	verifier := f.verifier(t)
	clear(f.key.PublicKey)
	f.key.Scopes[0].ProjectID = "prj_other"
	if _, err := verifier.Verify(f.vector.CompactJWS, f.now, f.attempt); err != nil {
		t.Fatal(err)
	}
}

func reject(t *testing.T, verifier *regproof.Verifier, proof string, f fixture, reason error, field string) {
	t.Helper()
	verified, err := verifier.Verify(proof, f.now, f.attempt)
	var failure *regproof.VerificationError
	if !errors.Is(err, reason) || !errors.As(err, &failure) || failure.Field != field {
		t.Fatalf("failure = %v, want %v at %s", err, reason, field)
	}
	if verified != (regproof.Verified{}) {
		t.Fatalf("rejected proof yielded identity %+v", verified)
	}
}

func jsonFields(t *testing.T, data []byte) map[string]any {
	t.Helper()
	var values map[string]any
	if err := json.Unmarshal(data, &values); err != nil {
		t.Fatal(err)
	}
	return values
}

func canonicalJSON(t *testing.T, data map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := jcs.Transform(raw)
	if err != nil {
		t.Fatal(err)
	}
	return string(canonical)
}

func setJSONField(t *testing.T, raw, field string, value any) string {
	t.Helper()
	fields := jsonFields(t, []byte(raw))
	fields[field] = value
	return canonicalJSON(t, fields)
}

func signFixture(t *testing.T, header, payload string) string {
	t.Helper()
	// RFC 8032 test seed for the public key used in the published vector.
	seed, err := hex.DecodeString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	if err != nil {
		t.Fatal(err)
	}
	encoding := base64.RawURLEncoding
	message := encoding.EncodeToString([]byte(header)) + "." + encoding.EncodeToString([]byte(payload))
	signature := ed25519.Sign(ed25519.NewKeyFromSeed(seed), []byte(message))
	return message + "." + encoding.EncodeToString(signature)
}

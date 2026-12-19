// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderproof

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestDatabaseOrderProofRolesAndNativeCorrelation(t *testing.T) {
	settings, admission, permit, resources, publication := proofFacts()
	private, public := proofKeys()
	checks := proofChecks()
	v, err := NewVerifier(settings, public, checks)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	outcome := resources.Effects[0].Resolution.Outcome
	order := permit.Intent.Order
	for _, tc := range []struct {
		role Role
		sign func(*Signer) ([]byte, error)
		read func([]byte) (bool, error)
	}{
		{AdmissionRole, func(s *Signer) ([]byte, error) { return s.SignAdmission(ctx, admission) },
			func(raw []byte) (bool, error) { return hasProof(v.VerifyAdmission(ctx, admission, raw)) }},
		{PermitRole, func(s *Signer) ([]byte, error) { return s.SignPermit(ctx, permit) },
			func(raw []byte) (bool, error) { return v.VerifyPermit(ctx, permit, raw) }},
		{OutcomeRole, func(s *Signer) ([]byte, error) { return s.SignAppliedOutcome(ctx, outcome) },
			func(raw []byte) (bool, error) { return hasProof(v.VerifyOutcome(ctx, outcome, raw)) }},
		{CloseRole, func(s *Signer) ([]byte, error) { return s.SignClose(ctx, order) },
			func(raw []byte) (bool, error) { return hasProof(v.VerifyClose(ctx, order, raw)) }},
		{ResourcesRole, func(s *Signer) ([]byte, error) { return s.SignResources(ctx, resources) },
			func(raw []byte) (bool, error) { return hasProof(v.VerifyResources(ctx, resources.Resources, raw)) }},
		{PublicationRole, func(s *Signer) ([]byte, error) { return s.SignPublication(ctx, publication) },
			func(raw []byte) (bool, error) {
				return hasProof(v.VerifyPublication(ctx, publication.Publication, raw))
			}},
	} {
		t.Run(string(tc.role), func(t *testing.T) {
			s, err := NewSigner(settings, tc.role, private[tc.role], checks)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := tc.sign(s)
			if err != nil {
				t.Fatal(err)
			}
			if ok, err := tc.read(raw); !ok || err != nil {
				t.Fatalf("exact typed statement rejected: %v", err)
			}
			if tc.role != CloseRole {
				if _, err := s.SignClose(ctx, order); !errors.Is(err, dborderowner.ErrDenied) {
					t.Fatal("foreign role signed a closure")
				}
				if verified, err := v.VerifyClose(ctx, order, raw); !verified.ValidUntil.IsZero() || err != nil {
					t.Fatal("foreign role verified as a closure")
				}
			}
			var native dborderowner.NativeEffectAttestation
			switch tc.role {
			case ResourcesRole:
				native = resources
			case PublicationRole:
				native = publication
			}
			if native != (dborderowner.NativeEffectAttestation{}) {
				if verified, err := v.VerifyEffectCorrelation(ctx, native, raw); verified.ValidUntil.IsZero() || err != nil {
					t.Fatalf("whole native correlation rejected: %v", err)
				}
				native.Effects[0].Resolution.Outcome.NativeDigest = fixtureDigest('b')
				if verified, err := v.VerifyEffectCorrelation(ctx, native, raw); !verified.ValidUntil.IsZero() || err != nil {
					t.Fatal("different journal outcome verified with the original native evidence")
				}
			}
		})
	}
}

func TestScopedPublicationProofSignsAndVerifiesEveryEnrollmentPin(t *testing.T) {
	settings, _, _, _, publication := proofFacts()
	legacy := settings
	settings.EnvironmentScoped = true
	settings.Vault.Namespace = settings.openBaoNamespace()
	publication.Publication.Vault = settings.Vault
	private, public := proofKeys()
	checks := proofChecks()
	signer, err := NewSigner(settings, PublicationRole, private[PublicationRole], checks)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewVerifier(settings, public, checks)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signer.SignPublication(t.Context(), publication); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatal("scoped publication signed without an enrollment pin")
	}
	publication.Publication.Enrollment = databaseidentity.OpenBaoEnrollment{Generation: fixtureID(99), NamespaceID: "native-namespace", MountAccessor: "kv_binding"}
	deadline := time.Now().Add(time.Second)
	ctx, cancel := context.WithDeadline(t.Context(), deadline)
	defer cancel()
	proof, err := signer.SignPublication(ctx, publication)
	if err != nil {
		t.Fatal(err)
	}
	if verified, err := verifier.VerifyEffectCorrelation(t.Context(), publication, proof); err != nil || verified.ValidUntil.IsZero() {
		t.Fatalf("scoped correlation rejected: %v", err)
	}
	if verified, err := verifier.VerifyPublication(t.Context(), publication.Publication, proof); err != nil || !verified.ValidUntil.Equal(deadline) {
		t.Fatalf("scoped projection rejected or not capped by the live proof: %v", err)
	}
	for _, alter := range []func(*databaseidentity.OpenBaoEnrollment){
		func(p *databaseidentity.OpenBaoEnrollment) { p.Generation = fixtureID(98) },
		func(p *databaseidentity.OpenBaoEnrollment) { p.NamespaceID = "replaced-namespace" },
		func(p *databaseidentity.OpenBaoEnrollment) { p.MountAccessor = "kv_replaced" },
	} {
		changed := publication
		alter(&changed.Publication.Enrollment)
		if v, err := verifier.VerifyEffectCorrelation(t.Context(), changed, proof); err != nil || !v.ValidUntil.IsZero() {
			t.Fatal("a changed pin verified in the signed correlation")
		}
		if v, err := verifier.VerifyPublication(t.Context(), changed.Publication, proof); err != nil || !v.ValidUntil.IsZero() {
			t.Fatal("a changed pin verified in the signed projection")
		}
	}
	settings.Vault.Namespace = "foreign"
	if _, err := NewSigner(settings, PublicationRole, private[PublicationRole], checks); !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatal("scoped signer accepted a foreign physical namespace")
	}
	legacySigner, err := NewSigner(legacy, PublicationRole, private[PublicationRole], checks)
	if err != nil {
		t.Fatal(err)
	}
	publication.Publication.Vault = legacy.Vault
	if _, err := legacySigner.SignPublication(t.Context(), publication); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatal("legacy signer accepted scoped evidence")
	}
}

func TestDatabaseOrderProofRejectsWrongScopePrincipalTimeAndKey(t *testing.T) {
	settings, admission, permit, _, _ := proofFacts()
	private, public := proofKeys()
	checks := proofChecks()
	s, err := NewSigner(settings, AdmissionRole, private[AdmissionRole], checks)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(settings, public, checks)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	raw, err := s.SignAdmission(ctx, admission)
	if err != nil {
		t.Fatal(err)
	}
	foreign := admission
	foreign.Key.Scope.Address.EnvironmentID = "ien-00000000000000002"
	if verified, err := v.VerifyAdmission(ctx, foreign, raw); !verified.ValidUntil.IsZero() || err != nil {
		t.Fatal("another Environment accepted the signed decision")
	}
	changed := admission
	changed.SpecRevision-- // Exact integers above the JCS double range remain distinct.
	if verified, err := v.VerifyAdmission(ctx, changed, raw); !verified.ValidUntil.IsZero() || err != nil {
		t.Fatal("adjacent high revision accepted the signed decision")
	}
	permitSigner, err := NewSigner(settings, PermitRole, private[PermitRole], checks)
	if err != nil {
		t.Fatal(err)
	}
	permitProof, err := permitSigner.SignPermit(ctx, permit)
	if err != nil {
		t.Fatal(err)
	}
	changedAttempt := permit
	changedAttempt.CNPGAttemptID = fixtureID(99)
	if ok, err := v.VerifyPermit(ctx, changedAttempt, permitProof); ok || err != nil {
		t.Fatal("another CNPG attempt accepted the signed permit")
	}
	permit.Intent.PrincipalUID = fixtureID(90)
	if _, err := permitSigner.SignPermit(ctx, permit); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatal("another native writer UID received a permit")
	}
	for _, now := range []time.Time{time.Now().Add(time.Minute), time.Now().Add(-time.Minute)} {
		forgedTime := signedFixtureTime(t, raw, private[AdmissionRole].PrivateKey, now)
		if verified, err := v.VerifyAdmission(ctx, admission, forgedTime); !verified.ValidUntil.IsZero() || err != nil {
			t.Fatal("future or expired signed statement verified")
		}
	}
	public[PermitRole] = public[AdmissionRole]
	if _, err := NewVerifier(settings, public, checks); !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatal("installed one public key for multiple proof roles")
	}
}

func TestDatabaseOrderProofRequiresIndependentCurrentAuthority(t *testing.T) {
	settings, admission, permit, _, _ := proofFacts()
	private, public := proofKeys()
	checks := proofChecks()
	checks.Permit = func(context.Context, dborderowner.EffectPermit) (bool, time.Time, error) {
		return true, permit.ExpiresAt.Add(-time.Second), nil
	}
	s, err := NewSigner(settings, PermitRole, private[PermitRole], checks)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SignPermit(t.Context(), permit); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatal("permit outlived its independent authorization")
	}
	checks = proofChecks()
	s, err = NewSigner(settings, AdmissionRole, private[AdmissionRole], checks)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := s.SignAdmission(t.Context(), admission)
	if err != nil {
		t.Fatal(err)
	}
	checks.Admission = func(context.Context, dborderowner.Admission) (bool, time.Time, error) {
		return false, time.Time{}, errors.New("private source failure")
	}
	v, err := NewVerifier(settings, public, checks)
	if err != nil {
		t.Fatal(err)
	}
	if verified, err := v.VerifyAdmission(t.Context(), admission, raw); !verified.ValidUntil.IsZero() || err != dborderowner.ErrUnavailable {
		t.Fatal("valid signature replaced the current authority or exposed its error")
	}
	checks.Admission = nil
	if _, err := NewVerifier(settings, public, checks); !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatal("installed verifier without its current authority")
	}
}

func TestDatabaseOrderProofReturnsShortestAuthenticatedDeadline(t *testing.T) {
	settings, admission, _, _, _ := proofFacts()
	private, public := proofKeys()
	checks := proofChecks()
	s, err := NewSigner(settings, AdmissionRole, private[AdmissionRole], checks)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := s.SignAdmission(t.Context(), admission)
	if err != nil {
		t.Fatal(err)
	}
	var wire claims
	if _, ok := jwsv1.Decode(string(raw), string(AdmissionRole), &wire); !ok {
		t.Fatal("cannot identify fixture proof expiry")
	}
	signedUntil := proofTime(wire.ExpiresAt)
	currentUntil := signedUntil.Add(-5 * time.Second)
	checks.Admission = func(context.Context, dborderowner.Admission) (bool, time.Time, error) {
		return true, currentUntil, nil
	}
	v, err := NewVerifier(settings, public, checks)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []time.Time{currentUntil, signedUntil} {
		verified, err := v.VerifyAdmission(t.Context(), admission, raw)
		if err != nil || !verified.ValidUntil.Equal(want) {
			t.Fatalf("verified deadline = %v, want %v (%v)", verified.ValidUntil, want, err)
		}
		currentUntil = signedUntil.Add(5 * time.Second)
	}
}

func hasProof(verified dborderowner.ProofVerification, err error) (bool, error) {
	return !verified.ValidUntil.IsZero(), err
}

func signedFixtureTime(t *testing.T, raw []byte, key ed25519.PrivateKey, at time.Time) []byte {
	t.Helper()
	var c claims
	if _, ok := jwsv1.Decode(string(raw), string(AdmissionRole), &c); !ok {
		t.Fatal("fixture proof cannot be decoded")
	}
	c.IssuedAt, c.ExpiresAt = at.UTC().Format(time.RFC3339Nano), at.Add(time.Second).UTC().Format(time.RFC3339Nano)
	body, err := segment(c)
	if err != nil {
		t.Fatal(err)
	}
	header, _, _ := strings.Cut(string(raw), ".")
	input := header + "." + body
	return []byte(input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte(input))))
}

func proofChecks() Checks {
	return Checks{Admission: allow[dborderowner.Admission], Permit: allow[dborderowner.EffectPermit],
		Outcome: allow[dborderowner.EffectOutcome], Close: allow[dborderowner.EffectOrder],
		Resources: allow[dborderowner.ResourceAttestation], Publication: allow[dborderowner.PublicationAttestation],
		Correlation: allow[dborderowner.NativeEffectAttestation]}
}

func allow[T any](context.Context, T) (bool, time.Time, error) {
	return true, time.Now().Add(time.Minute), nil
}

func proofKeys() (map[Role]SigningKey, map[Role]VerificationKey) {
	private := make(map[Role]SigningKey)
	public := make(map[Role]VerificationKey)
	for i, role := range []Role{AdmissionRole, PermitRole, OutcomeRole, CloseRole, ResourcesRole, PublicationRole} {
		seed := sha256.Sum256([]byte(role))
		key := ed25519.NewKeyFromSeed(seed[:])
		issuer := fmt.Sprintf("fixture-owner-%d", i)
		private[role] = SigningKey{Issuer: issuer, KeyID: "fixture-key", PrivateKey: key}
		public[role] = VerificationKey{Issuer: issuer, KeyID: "fixture-key", PublicKey: key.Public().(ed25519.PublicKey)}
	}
	return private, public
}

func proofFacts() (Settings, dborderowner.Admission, dborderowner.EffectPermit, dborderowner.NativeEffectAttestation, dborderowner.NativeEffectAttestation) {
	settings := Settings{Scope: dborderowner.Scope{InstallationID: "fixture", Address: store.Address{AccountID: "account", ProjectID: "project",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}}, Audience: "database-owner", ControllerSubjectID: "service_account:controller",
		CNPGWriter: Principal{Name: "system:serviceaccount:db-infra:writer", UID: fixtureID(10)}, BindingWriter: Principal{Name: "broker", UID: fixtureID(11)},
		ClusterID: "cluster", NamespaceUID: fixtureID(12), Vault: vaultkv.Endpoint{Origin: "https://vault.example", KVMount: "binding", AuthMode: vaultkv.AuthProtectedOAuth}}
	order := dborderowner.EffectOrder{Key: dborderowner.Key{Scope: settings.Scope, RequestID: "notes"}, AttemptID: fixtureID(1), DecisionID: fixtureID(2)}
	admission := dborderowner.Admission{Key: order.Key, Class: spec.DatabaseClassPostgresSmall, AttemptID: order.AttemptID, DecisionID: order.DecisionID,
		ControllerSubjectID: settings.ControllerSubjectID, AssignmentGeneration: 3, SpecRevision: 1<<53 + 1,
		SpecDigest: fixtureDigest('a'), ProtectedTargetsDigest: fixtureDigest('b')}
	resource := dborderowner.ResourceAttestation{Key: order.Key, AttemptID: order.AttemptID, Resources: dborderowner.Resources{
		ClusterID: settings.ClusterID, NamespaceUID: settings.NamespaceUID, DatabaseClusterUID: fixtureID(13), DatabaseUID: fixtureID(14), RuntimeRoleUID: fixtureID(15)}}
	now := time.Now().UTC().Truncate(time.Microsecond)
	native := dborderowner.NativeEffectAttestation{Resources: resource}
	for i, operation := range []dborderowner.EffectOperation{dborderowner.CreateCluster, dborderowner.CreateDatabase,
		dborderowner.CreateMigrationRole, dborderowner.CreateRuntimeRole, dborderowner.CreateBinding} {
		intent := dborderowner.EffectIntent{Order: order, Operation: operation, ProviderPlanDigest: fixtureDigest('b'), TargetDigest: fixtureDigest('c'),
			PlanDigest: fixtureDigest('d'), Principal: settings.CNPGWriter.Name, PrincipalUID: settings.CNPGWriter.UID}
		attempt := fixtureID(20 + i)
		if operation == dborderowner.CreateBinding {
			attempt = ""
			intent.Principal, intent.PrincipalUID, intent.BindingPayloadDigest = settings.BindingWriter.Name, settings.BindingWriter.UID, fixtureDigest('e')
		}
		permit := dborderowner.EffectPermit{ID: fixtureID(30 + i), RequestID: fixtureID(40 + i), CNPGAttemptID: attempt, Intent: intent, ExpiresAt: now.Add(15 * time.Second)}
		native.Effects[i] = dborderowner.AppliedEffect{
			Dispatch: dborderowner.EffectDispatch{Permit: permit, RequestID: permit.RequestID, ProofDigest: fixtureDigest('c'), ConsumedAt: now.Add(-time.Second)},
			Resolution: dborderowner.EffectResolution{Outcome: dborderowner.EffectOutcome{Intent: intent, PermitID: permit.ID, RequestID: permit.RequestID,
				Disposition: dborderowner.EffectApplied, NativeDigest: fixtureDigest('a')}, ProofDigest: fixtureDigest('b'), ResolvedAt: now},
		}
	}
	publication := native
	logical := "db-" + strings.Repeat("a", 64)
	publication.Publication = dborderowner.PublicationAttestation{ResourceAttestation: resource, Vault: settings.Vault,
		Binding: dborderowner.Binding{SourceID: logical, LogicalVersion: "initial", Reference: workloaddelivery.Reference{Path: "binding/data/environment/" + logical, Version: "1"}}}
	native.Effects[4] = dborderowner.AppliedEffect{}
	return settings, admission, native.Effects[0].Dispatch.Permit, native, publication
}

func fixtureDigest(ch rune) string { return "sha256:" + strings.Repeat(string(ch), 64) }
func fixtureID(n int) string       { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }

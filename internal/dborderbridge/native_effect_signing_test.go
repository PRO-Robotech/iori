// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderproof"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func TestNativeEffectPermitRequiresCurrentScopeAndUnspentDispatch(t *testing.T) {
	f := newEffectSigningFixture(t)
	ctx := t.Context()
	claim := dbordereffect.CreateClaim{Target: f.objects[0].Target, Request: f.request(0)}
	signed, err := f.owner.CNPG.Admission.SignPermit(ctx, claim)
	if err != nil || signed.Permit.CNPGAttemptID != claim.Request.CNPGAttemptID ||
		signed.Permit.Intent != claim.Request.Intent || signed.Permit.RequestID != claim.Request.RequestID ||
		signed.Permit.ExpiresAt.After(f.nativeUntil) {
		t.Fatalf("CNPG permit did not bind the reserved write and live guard: %v", err)
	}
	if ok, err := f.verify.VerifyPermit(ctx, signed.Permit, signed.Proof); err != nil || !ok {
		t.Fatalf("valid CNPG permit was denied: %v", err)
	}
	replaced := signed.Permit
	replaced.CNPGAttemptID = effectSigningUID(91)
	if ok, err := f.verify.VerifyPermit(ctx, replaced, signed.Proof); err != nil || ok {
		t.Fatalf("permit authenticated a replacement reservation: %v", err)
	}
	f.spent = true
	if ok, err := f.verify.VerifyPermit(ctx, signed.Permit, signed.Proof); err != nil || ok {
		t.Fatalf("spent permit replay authenticated: %v", err)
	}
	if _, err := f.owner.CNPG.Admission.SignPermit(ctx, claim); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("the signer reissued a permit for a spent write: %v", err)
	}
	f.spent = false
	f.source.SpecRevision--
	if ok, err := f.verify.VerifyPermit(ctx, signed.Permit, signed.Proof); err != nil || ok {
		t.Fatalf("revoked live declaration authenticated an outstanding permit: %v", err)
	}
	f.source.SpecRevision++

	binding := dbordereffect.OpenBaoBindingClaim{Target: dbordereffect.OpenBaoBindingTarget{Vault: f.publication.Publication.Vault,
		Binding: f.publication.Publication.Binding}, Request: f.request(4)}
	bounded, cancel := context.WithDeadline(ctx, f.nativeUntil)
	defer cancel()
	wrongBinding := binding
	wrongBinding.Target.Binding.Reference.Version = "2"
	if _, err := f.owner.OpenBao.Broker.SignPermit(bounded, wrongBinding); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("binding signer accepted a different version: %v", err)
	}
	bindingPermit, err := f.owner.OpenBao.Broker.SignPermit(bounded, binding)
	if err != nil {
		t.Fatalf("binding permit did not use verified material: %v", err)
	}
	f.materialChanged = true
	if ok, err := f.verify.VerifyPermit(ctx, bindingPermit.Permit, bindingPermit.Proof); err != nil || ok {
		t.Fatalf("changed current material authenticated an outstanding binding permit: %v", err)
	}
}

func TestNativeEffectProofsRecheckIndependentObservedEffects(t *testing.T) {
	f := newEffectSigningFixture(t)
	ctx := t.Context()
	cnpg, err := f.owner.CNPG.SignOutcome(ctx, f.observations[0])
	if err != nil {
		t.Fatal(err)
	}
	if verified, err := f.verify.VerifyOutcome(ctx, f.observations[0].Outcome, cnpg); err != nil || verified.ValidUntil.IsZero() {
		t.Fatalf("valid CNPG outcome was denied: %v", err)
	}
	bao, err := f.owner.OpenBao.SignOutcome(ctx, f.binding)
	if err != nil {
		t.Fatal(err)
	}
	if verified, err := f.verify.VerifyOutcome(ctx, f.binding.Outcome, bao); err != nil || verified.ValidUntil.IsZero() ||
		verified.ValidUntil.After(f.nativeUntil) {
		t.Fatalf("valid binding outcome lost its current native validity bound: %v", err)
	}
	if _, err := f.owner.CNPG.SignOutcome(ctx, dbordereffect.CNPGCreateObservation{Outcome: f.binding.Outcome}); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("CNPG accepted a binding outcome: %v", err)
	}
	resourceFact := f.publication
	resourceFact.Publication, resourceFact.Effects[4] = dborderowner.PublicationAttestation{}, dborderowner.AppliedEffect{}
	resources, err := f.owner.CNPG.SignResources(ctx, dbordereffect.CNPGResourceEvidence{Attestation: resourceFact})
	if err != nil {
		t.Fatal(err)
	}
	publication, err := f.owner.SignPublication(ctx, f.publication)
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []struct {
		fact  dborderowner.NativeEffectAttestation
		proof []byte
	}{
		{resourceFact, resources}, {f.publication, publication},
	} {
		if verified, err := f.verify.VerifyEffectCorrelation(ctx, input.fact, input.proof); err != nil || verified.ValidUntil.IsZero() {
			t.Fatalf("valid correlation was denied: %v", err)
		}
	}
	if verified, err := f.verify.VerifyEffectCorrelation(ctx, f.publication, resources); err != nil || !verified.ValidUntil.IsZero() {
		t.Fatalf("resources proof used as a publication proof: %v", err)
	}
	replaced := resourceFact
	replaced.Effects[0].Dispatch.ProofDigest = f.digest("b")
	if _, err := f.owner.CNPG.SignResources(ctx, dbordereffect.CNPGResourceEvidence{Attestation: replaced}); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("resource signer accepted substituted WAL receipts: %v", err)
	}
	f.observations[0].ObjectUID = effectSigningUID(94)
	if verified, err := f.verify.VerifyEffectCorrelation(ctx, resourceFact, resources); err != nil || !verified.ValidUntil.IsZero() {
		t.Fatalf("resource replay survived a same-name object replacement: %v", err)
	}
	f.observations[0].Outcome.NativeDigest = f.digest("c")
	if verified, err := f.verify.VerifyOutcome(ctx, resourceFact.Effects[0].Resolution.Outcome, cnpg); err != nil || !verified.ValidUntil.IsZero() {
		t.Fatalf("outcome replay survived a changed audit correlation: %v", err)
	}
	f.observations[0].ObjectUID = resourceFact.Resources.Resources.DatabaseClusterUID
	f.observations[0].Outcome = resourceFact.Effects[0].Resolution.Outcome
	f.binding.Enrollment.MountAccessor = "kv_recreated"
	if verified, err := f.verify.VerifyEffectCorrelation(ctx, f.publication, publication); err != nil || !verified.ValidUntil.IsZero() {
		t.Fatalf("publication replay survived a changed OpenBao incarnation: %v", err)
	}
	f.binding.Enrollment = f.publication.Publication.Enrollment
	f.withdraw()
	if verified, err := f.verify.VerifyEffectCorrelation(ctx, f.publication, publication); !errors.Is(err, dborderowner.ErrUnavailable) ||
		!verified.ValidUntil.IsZero() {
		t.Fatalf("proof verified after the assignment owner withdrew: %v", err)
	}
}

type effectSigningFixture struct {
	owner                  NativeOwnerConfig
	verify                 *dborderproof.Verifier
	publication            dborderowner.NativeEffectAttestation
	observations           [4]dbordereffect.CNPGCreateObservation
	objects                []dbordereffect.CNPGCreateObject
	source                 SourceOrder
	binding                dbordereffect.OpenBaoBindingObservation
	nativeUntil            time.Time
	withdraw               context.CancelFunc
	spent, materialChanged bool
}

func (f *effectSigningFixture) request(index int) dborderowner.EffectRequest {
	p := f.publication.Effects[index].Dispatch.Permit
	return dborderowner.EffectRequest{Intent: p.Intent, RequestID: p.RequestID, CNPGAttemptID: p.CNPGAttemptID}
}

func (*effectSigningFixture) digest(char string) string { return "sha256:" + strings.Repeat(char, 64) }

func effectSigningUID(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }

func newEffectSigningFixture(t *testing.T) *effectSigningFixture {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Microsecond)
	ctx, cancel := context.WithDeadline(t.Context(), now.Add(20*time.Second))
	t.Cleanup(cancel)
	f := &effectSigningFixture{nativeUntil: now.Add(10 * time.Second), withdraw: cancel}
	scope := dborderowner.Scope{InstallationID: "kind", Address: store.Address{
		AccountID: "tenant", ProjectID: "project", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}}
	namespace := dbordereffect.NamespaceTarget{Scope: scope, ClusterID: "cluster", Namespace: "prt-cnpg", NamespaceUID: effectSigningUID(1)}
	vault := vaultkv.Endpoint{Origin: "https://bao.example", AuthMode: vaultkv.AuthProtectedOAuth, KVMount: "database",
		Namespace: databaseidentity.OpenBaoNamespace(scope.InstallationID, scope.Address.AccountID, scope.Address.ProjectID, scope.Address.ApplicationID, scope.Address.EnvironmentID)}
	writer := dbordereffect.WriterIdentity{Username: "system:serviceaccount:prt-iori:iori-controller", UID: effectSigningUID(2)}
	broker := dborderproof.Principal{Name: "broker", UID: effectSigningUID(3)}
	controller := "controller"
	settings := dborderproof.Settings{Scope: scope, Audience: "database-authority", ControllerSubjectID: "service_account:" + controller,
		CNPGWriter: dborderproof.Principal{Name: writer.Username, UID: writer.UID}, BindingWriter: broker,
		ClusterID: namespace.ClusterID, NamespaceUID: namespace.NamespaceUID, Vault: vault, EnvironmentScoped: true}
	registry := dborderowner.Config{Scope: scope, ClusterID: namespace.ClusterID, NamespaceUID: namespace.NamespaceUID, Vault: vault,
		VaultPathPrefix: "database/data/orders", EnvironmentScoped: true}
	effectOrder := dborderowner.EffectOrder{Key: dborderowner.Key{Scope: scope, RequestID: "database"}, AttemptID: effectSigningUID(4), DecisionID: effectSigningUID(5)}
	binding, err := registry.ExpectedBinding(effectOrder.Key)
	if err != nil {
		t.Fatal(err)
	}
	resources := dborderowner.Resources{ClusterID: namespace.ClusterID, NamespaceUID: namespace.NamespaceUID,
		DatabaseClusterUID: effectSigningUID(10), DatabaseUID: effectSigningUID(11), RuntimeRoleUID: effectSigningUID(13)}
	pin := databaseidentity.OpenBaoEnrollment{Generation: effectSigningUID(16), NamespaceID: "namespace_id", MountAccessor: "kv_mount"}
	f.publication.Resources = dborderowner.ResourceAttestation{Key: effectOrder.Key, AttemptID: effectOrder.AttemptID, Resources: resources}
	f.publication.Publication = dborderowner.PublicationAttestation{ResourceAttestation: f.publication.Resources, Binding: binding, Vault: vault, Enrollment: pin}
	for i, operation := range [...]dborderowner.EffectOperation{dborderowner.CreateCluster, dborderowner.CreateDatabase,
		dborderowner.CreateMigrationRole, dborderowner.CreateRuntimeRole, dborderowner.CreateBinding} {
		intent := dborderowner.EffectIntent{Order: effectOrder, Operation: operation, TargetDigest: f.digest("f"), PlanDigest: f.digest("a"),
			ProviderPlanDigest: f.digest("b"), Principal: writer.Username, PrincipalUID: writer.UID}
		permit := dborderowner.EffectPermit{ID: effectSigningUID(20 + i), RequestID: effectSigningUID(25 + i), CNPGAttemptID: effectSigningUID(30 + i),
			ExpiresAt: now.Add(-time.Second)}
		if i < 4 {
			target := dbordereffect.CreateTarget{NamespaceTarget: namespace, Name: fmt.Sprintf("item-%d", i),
				Kind:     [...]string{"Cluster", "Database", "DatabaseRole", "DatabaseRole"}[i],
				Resource: [...]string{"clusters", "databases", "databaseroles", "databaseroles"}[i]}
			intent.TargetDigest = dbordereffect.TargetDigest(target, operation)
			f.objects = append(f.objects, dbordereffect.CNPGCreateObject{Operation: operation, Target: target})
		} else {
			intent.Principal, intent.PrincipalUID, intent.BindingPayloadDigest = broker.Name, broker.UID, f.digest("e")
			permit.CNPGAttemptID = ""
		}
		permit.Intent = intent
		outcome := dborderowner.EffectOutcome{Intent: intent, PermitID: permit.ID, RequestID: permit.RequestID,
			Disposition: dborderowner.EffectApplied, NativeDigest: f.digest("d")}
		f.publication.Effects[i] = dborderowner.AppliedEffect{
			Dispatch:   dborderowner.EffectDispatch{Permit: permit, RequestID: permit.RequestID, ConsumedAt: now.Add(-3 * time.Second), ProofDigest: f.digest("a")},
			Resolution: dborderowner.EffectResolution{Outcome: outcome, ResolvedAt: now.Add(-2 * time.Second), ProofDigest: f.digest("b")},
		}
		if i < 4 {
			f.observations[i] = dbordereffect.CNPGCreateObservation{Outcome: outcome, ObjectUID: effectSigningUID(10 + i),
				AuditID: effectSigningUID(40 + i), CompletedAt: now.Add(-3 * time.Second)}
		} else {
			f.binding = dbordereffect.OpenBaoBindingObservation{Outcome: outcome, Version: "1", Enrollment: pin, ValidUntil: f.nativeUntil}
		}
	}
	accepted := dborderowner.AcceptedOrder{AcceptedAt: now.Add(-time.Minute), EvidenceDigest: f.digest("a"),
		Admission: dborderowner.Admission{Key: effectOrder.Key, AttemptID: effectOrder.AttemptID, DecisionID: effectOrder.DecisionID,
			Class: spec.DatabaseClassPostgresSmall, ControllerSubjectID: settings.ControllerSubjectID, AssignmentGeneration: 1, SpecRevision: 1,
			SpecDigest: f.digest("a"), ProtectedTargetsDigest: f.digest("b")}}
	f.source = sourceOrder(accepted.Admission)

	publicKeys := make(map[dborderproof.Role]dborderproof.VerificationKey)
	keyFor := func(role dborderproof.Role, index int) dborderproof.SigningKey {
		seed := make([]byte, ed25519.SeedSize)
		seed[0] = byte(index)
		private := ed25519.NewKeyFromSeed(seed)
		id := fmt.Sprintf("role-%d", index)
		publicKeys[role] = dborderproof.VerificationKey{Issuer: "authority", KeyID: id, PublicKey: private.Public().(ed25519.PublicKey)}
		return dborderproof.SigningKey{Issuer: "authority", KeyID: id, PrivateKey: private}
	}
	keyFor(dborderproof.AdmissionRole, 1)
	keyFor(dborderproof.CloseRole, 2)
	f.owner = NativeOwnerConfig{Registry: registry, ControllerID: controller, ControllerHomeAccountID: "home", MaxPermit: 15 * time.Second,
		CNPG: NativeCNPGAuthorities{Writer: dbordereffect.CNPGCreateClientConfig{Namespace: namespace, Writer: writer}},
		Proof: NativeProofAuthorities{Audience: settings.Audience, Keys: publicKeys, Checks: dborderproof.Checks{
			Admission: denyCNPGProof[dborderowner.Admission], Close: denyCNPGProof[dborderowner.EffectOrder]}},
		EffectSigning: &NativeEffectSigningConfig{Permit: keyFor(dborderproof.PermitRole, 3), Outcome: keyFor(dborderproof.OutcomeRole, 4),
			Resources: keyFor(dborderproof.ResourcesRole, 5), Publication: keyFor(dborderproof.PublicationRole, 6)}}
	signing, err := configureNativeEffectSigning(ctx, &f.owner, settings)
	if err != nil {
		t.Fatal(err)
	}
	c := &signing.checks
	c.guard = func(context.Context) (time.Time, error) { return f.nativeUntil, nil }
	c.findOrder = func(context.Context, dborderowner.Key) (dborderowner.Order, error) {
		return dborderowner.Order{Accepted: accepted, Resources: &resources}, nil
	}
	c.readSource = func(context.Context, string) (SourceOrder, error) { return f.source, nil }
	c.pending = func(_ context.Context, asked dborderowner.EffectRequest) error {
		if f.spent || (asked != f.request(0) && asked != f.request(4)) {
			return dborderowner.ErrDenied
		}
		return nil
	}
	c.expectedBinding = registry.ExpectedBinding
	c.resolveObjects = func(context.Context, dborderowner.EffectOrder) ([]dbordereffect.CNPGCreateObject, error) {
		return f.objects, nil
	}
	c.readApplied = func(_ context.Context, _ dborderowner.EffectOrder, publication bool) ([5]dborderowner.AppliedEffect, databaseidentity.OpenBaoEnrollment, error) {
		journal := f.publication.Effects
		if publication {
			return journal, pin, nil
		}
		journal[4] = dborderowner.AppliedEffect{}
		return journal, databaseidentity.OpenBaoEnrollment{}, nil
	}
	c.observeCNPG = func(_ context.Context, target dbordereffect.CreateTarget, _ dborderowner.EffectOrder,
		operation dborderowner.EffectOperation,
	) (dbordereffect.CNPGCreateObservation, error) {
		for i, object := range f.objects {
			if target == object.Target && operation == object.Operation {
				return f.observations[i], nil
			}
		}
		return dbordereffect.CNPGCreateObservation{}, dborderowner.ErrDenied
	}
	c.bindingMaterial = func(_ context.Context, asked dbordereffect.OpenBaoBindingClaim) (dbordereffect.CNPGMaterialSourceProof, error) {
		if f.materialChanged || asked.Request != f.request(4) || asked.Target.Binding != binding || asked.Target.Vault != vault {
			return dbordereffect.CNPGMaterialSourceProof{}, dborderowner.ErrDenied
		}
		return dbordereffect.CNPGMaterialSourceProof{ValidUntil: f.nativeUntil}, nil
	}
	c.observeBinding = func(context.Context, dborderowner.EffectOrder) (dbordereffect.OpenBaoBindingObservation, error) {
		return f.binding, nil
	}
	f.verify, err = dborderproof.NewVerifier(settings, publicKeys, f.owner.Proof.Checks)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

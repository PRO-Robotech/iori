// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
)

func TestDatabaseOrderEffectRegistryPostgres(t *testing.T) {
	t.Run("legacy", func(t *testing.T) { checkDatabaseOrderEffectRegistry(t, false) })
	t.Run("environment", func(t *testing.T) { checkDatabaseOrderEffectRegistry(t, true) })
}

func checkDatabaseOrderEffectRegistry(t *testing.T, scoped bool) {
	t.Helper()
	ctx := t.Context()
	owner, peer, verifiers, wal, scope := effectFenceFixture(t)
	var enrollment databaseidentity.OpenBaoEnrollment
	if scoped {
		owner.config.EnvironmentScoped = true
		owner.config.Vault.Namespace = scope.openBaoNamespace()
		enrollment = fixtureOpenBaoEnrollment()
	}
	order := acceptEffectOrder(t, owner, scope, "verified", 100)
	owner.config.VerifyResources = func(_ context.Context, value ResourceAttestation, proof []byte) (ProofVerification, error) {
		return fixtureProofVerification(bytes.Equal(proof, fixtureProof("resource", value)))
	}
	owner.config.VerifyPublication = func(_ context.Context, value PublicationAttestation, proof []byte) (ProofVerification, error) {
		return fixtureProofVerification(bytes.Equal(proof, fixtureProof("publication", value)))
	}
	gate, err := OpenEffectFence(ctx, owner, verifiers)
	if err != nil {
		t.Fatal(err)
	}
	var checked int
	var closeOnVerify bool
	var receipts [5]AppliedEffect
	registry, err := NewEffectRegistry(gate, func(ctx context.Context, fact NativeEffectAttestation, proof []byte) (ProofVerification, error) {
		checked++
		expected := receipts
		if fact.Publication == (PublicationAttestation{}) {
			expected[4] = AppliedEffect{}
		}
		if fact.Effects != expected || fact.Resources.Resources.DatabaseUID != effectTestUID(111) {
			return ProofVerification{}, nil
		}
		if closeOnVerify {
			if _, err := gate.Close(ctx, order, fixtureProof("close", order)); err != nil {
				return ProofVerification{}, err
			}
		}
		return fixtureProofVerification(true)
	})
	if err != nil {
		t.Fatal(err)
	}
	resources := Resources{ClusterID: owner.config.ClusterID, NamespaceUID: owner.config.NamespaceUID,
		DatabaseClusterUID: effectTestUID(110), DatabaseUID: effectTestUID(111), RuntimeRoleUID: effectTestUID(112)}
	observation := ResourceAttestation{Key: order.Key, AttemptID: order.AttemptID, Resources: resources}
	pin := func(fact ResourceAttestation) (Resources, error) {
		return registry.PinResources(ctx, fact.Key, fact.AttemptID, fact.Resources, fixtureProof("resource", fact))
	}
	if _, err := pin(observation); !errors.Is(err, ErrNotFound) || checked != 0 {
		t.Fatalf("accepted an order with no native dispatches: checked=%d error=%v", checked, err)
	}
	if _, err := gate.FreezePlan(ctx, order); err != nil {
		t.Fatal(err)
	}
	bindingPermit := effectPermit(order, CreateBinding, 130)
	bindingPermit.ExpiresAt = time.Now().UTC().Add(29 * time.Second).Truncate(time.Microsecond)
	bindingRequest := EffectRequest{Intent: bindingPermit.Intent, RequestID: bindingPermit.RequestID}
	if _, err := gate.Consume(ctx, bindingPermit, bindingRequest, fixtureProof("permit", bindingPermit)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("permitted binding before CNPG outcomes: %v", err)
	}
	if err := gate.ClaimBindingIssuePermit(ctx, bindingPermit, bindingRequest, fixtureProof("permit", bindingPermit)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("allowed credential mint before CNPG outcomes: %v", err)
	}
	resolve := func(index int, operation EffectOperation) {
		t.Helper()
		permit := effectPermit(order, operation, 120+index*2)
		if operation == CreateBinding {
			permit = bindingPermit
		} else {
			reserveCNPGTest(t, gate, permit)
		}
		request := effectTestRequest(permit)
		dispatch, err := gate.Consume(ctx, permit, request, fixtureProof("permit", permit))
		if err != nil {
			t.Fatal(err)
		}
		outcome := EffectOutcome{Intent: permit.Intent, PermitID: permit.ID, RequestID: request.RequestID,
			Disposition: EffectApplied, NativeDigest: digest([]byte(operation))}
		if scoped && operation == CreateBinding {
			outcome.PublishedMaterialDigest = digest([]byte("the immutable public password and CA revisions"))
		}
		resolution, err := gate.Resolve(ctx, outcome, fixtureProof("outcome", outcome))
		if err != nil {
			t.Fatal(err)
		}
		receipts[index] = AppliedEffect{Dispatch: dispatch, Resolution: resolution}
	}
	for index, operation := range [...]EffectOperation{CreateCluster, CreateDatabase, CreateMigrationRole, CreateRuntimeRole} {
		resolve(index, operation)
	}
	if got, err := registry.ReadAppliedEffects(ctx, order, false); err != nil || got != receipts {
		t.Fatalf("resource signature snapshot lost exact WAL receipts: %v", err)
	}
	if _, err := registry.ReadAppliedEffects(ctx, order, true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("publication signature snapshot accepted a missing binding: %v", err)
	}
	wrongDecision := order
	wrongDecision.DecisionID = effectTestUID(114)
	if _, err := registry.ReadAppliedEffects(ctx, wrongDecision, false); !errors.Is(err, ErrDenied) {
		t.Fatalf("signature snapshot accepted a foreign decision: %v", err)
	}
	if _, err := gate.Consume(ctx, bindingPermit, bindingRequest, fixtureProof("permit", bindingPermit)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("permitted binding before independently pinned resources: %v", err)
	}
	wrongObservation := observation
	wrongObservation.Resources.DatabaseUID = effectTestUID(113)
	if _, err := pin(wrongObservation); !errors.Is(err, ErrDenied) {
		t.Fatalf("accepted a read-back contradicting the receipts: %v", err)
	}
	wal.unavailable.Store(true)
	if _, err := pin(observation); !errors.Is(err, ErrUnavailable) || checked != 1 {
		t.Fatalf("used an unconfirmed journal snapshot: checked=%d error=%v", checked, err)
	}
	wal.unavailable.Store(false)
	if pinned, err := pin(observation); err != nil || pinned != resources {
		t.Fatalf("failed to pin corroborated resources: %+v %v", pinned, err)
	}
	binding, err := registry.ExpectedBinding(order.Key)
	if err != nil {
		t.Fatal(err)
	}
	publication := PublicationAttestation{ResourceAttestation: observation, Binding: binding, Vault: owner.config.Vault, Enrollment: enrollment}
	publish := func() (Publication, error) {
		return registry.Publish(ctx, order.Key, order.AttemptID, resources, binding, fixtureProof("publication", publication))
	}
	if _, err := publish(); !errors.Is(err, ErrNotFound) || checked != 2 {
		t.Fatalf("published before confirming the exact KV CREATE: checked=%d error=%v", checked, err)
	}
	if _, err := gate.Consume(ctx, bindingPermit, bindingRequest, fixtureProof("permit", bindingPermit)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("permitted binding without durable issuance: %v", err)
	}
	if err := gate.ClaimBindingIssuePermit(ctx, bindingPermit, bindingRequest, []byte("self-issued permit")); !errors.Is(err, ErrDenied) {
		t.Fatalf("accepted an unauthenticated mint permit: %v", err)
	}
	record := func(value BindingIssuance) (BindingIssuance, error) {
		return gate.RecordBindingIssuance(ctx, value, fixtureProof("issuance", value))
	}
	issuanceFor := func(permit EffectPermit) BindingIssuance {
		issuance := effectTestIssuance(permit)
		issuance.Enrollment = enrollment
		return issuance
	}
	if scoped {
		if _, err := record(effectTestIssuance(bindingPermit)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("scoped issuer accepted missing enrollment: %v", err)
		}
	}
	if _, err := record(issuanceFor(bindingPermit)); !errors.Is(err, ErrDenied) {
		t.Fatalf("accepted evidence without a committed mint claim: %v", err)
	}
	mintClaim := func(permit EffectPermit) error {
		request := EffectRequest{Intent: permit.Intent, RequestID: permit.RequestID}
		return gate.ClaimBindingIssuePermit(ctx, permit, request, fixtureProof("permit", permit))
	}
	uncertainClaim := effectPermit(order, CreateBinding, 136)
	wal.unavailable.Store(true)
	err = mintClaim(uncertainClaim)
	wal.unavailable.Store(false)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("granted mint after uncertain WAL: %v", err)
	}
	if err := mintClaim(uncertainClaim); !errors.Is(err, ErrConflict) {
		t.Fatalf("regranted an indeterminate claim after it committed: %v", err)
	}

	start := make(chan struct{})
	claims := make(chan error, 2)
	for range 2 {
		go func() {
			<-start
			claims <- mintClaim(bindingPermit)
		}()
	}
	close(start)
	winners := 0
	for range 2 {
		switch err := <-claims; err {
		case nil:
			winners++
		case ErrConflict:
		default:
			t.Fatalf("unexpected concurrent mint claim result: %v", err)
		}
	}
	if winners != 1 {
		t.Fatalf("concurrent mint claims authorized %d mints, want one", winners)
	}
	alternate := bindingPermit
	alternate.ID = effectTestUID(140)
	if err := mintClaim(alternate); !errors.Is(err, ErrConflict) {
		t.Fatalf("accepted a new permit for an already claimed request: %v", err)
	}
	alternate = bindingPermit
	alternate.RequestID = effectTestUID(141)
	if err := mintClaim(alternate); !errors.Is(err, ErrConflict) {
		t.Fatalf("accepted a new request for an already claimed permit: %v", err)
	}
	issuance := issuanceFor(bindingPermit)
	mismatched := issuance
	mismatched.PermitProofDigest = digest([]byte("different signed permit"))
	if _, err := record(mismatched); !errors.Is(err, ErrDenied) {
		t.Fatalf("accepted issuance for another signed proof: %v", err)
	}
	mismatched = issuance
	mismatched.Intent.BindingPayloadDigest = digest([]byte("different binding payload"))
	if _, err := record(mismatched); !errors.Is(err, ErrDenied) {
		t.Fatalf("accepted issuance for another binding body: %v", err)
	}
	mismatched = issuance
	mismatched.ExpiresAt = bindingPermit.ExpiresAt.Add(time.Microsecond)
	if _, err := record(mismatched); !errors.Is(err, ErrDenied) {
		t.Fatalf("accepted issuance beyond the claimed permit: %v", err)
	}
	if _, err := gate.RecordBindingIssuance(ctx, issuance, []byte("self-issued credential evidence")); !errors.Is(err, ErrDenied) {
		t.Fatalf("accepted unauthenticated issuance evidence: %v", err)
	}
	wal.unavailable.Store(true)
	got, err := record(issuance)
	wal.unavailable.Store(false)
	if got != (BindingIssuance{}) || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("exposed issuance without WAL confirmation: %v", err)
	}
	if got, err := gate.FindBindingIssuance(ctx, order, issuance.RequestID); err != nil || got != issuance {
		t.Fatalf("lost committed issuance after uncertain WAL reply: %v", err)
	}
	if got, err := record(issuance); err != nil || got != issuance {
		t.Fatalf("exact authenticated retry changed issuance: %v", err)
	}
	verifiers.VerifyBindingIssuance = func(_ context.Context, value BindingIssuance, proof []byte) (bool, error) {
		return bytes.Equal(proof, fixtureProof("another authenticated issuance proof", value)), nil
	}
	alternateAuthority, err := OpenEffectFence(ctx, owner, verifiers)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := alternateAuthority.RecordBindingIssuance(ctx, issuance, fixtureProof("another authenticated issuance proof", issuance)); !errors.Is(err, ErrConflict) {
		t.Fatalf("replaced the original credential authority proof: %v", err)
	}
	if err := gate.ClaimBindingIssuePermit(ctx, bindingPermit, bindingRequest, fixtureProof("permit", bindingPermit)); !errors.Is(err, ErrConflict) {
		t.Fatalf("permitted mint replay for an already recorded request: %v", err)
	}
	if _, err := peer.pool.Exec(ctx, `SELECT request_id FROM iori_db_order.effect_binding_issuances`); err == nil {
		t.Fatal("ordinary registry role accessed binding issuance")
	} else {
		var denied *pgconn.PgError
		if !errors.As(err, &denied) || denied.Code != "42501" {
			t.Fatalf("unexpected ordinary registry read failure: %v", err)
		}
	}
	foreign := order
	foreign.Key.Scope = peer.config.Scope
	if _, err := gate.FindBindingIssuance(ctx, foreign, issuance.RequestID); !errors.Is(err, ErrDenied) {
		t.Fatalf("read binding issuance across an environment: %v", err)
	}
	conflict := issuance
	conflict.SourceDigest = digest([]byte("another audit source"))
	if _, err := record(conflict); !errors.Is(err, ErrConflict) {
		t.Fatalf("replaced the committed audit source: %v", err)
	}
	reissued := bindingPermit
	reissued.ExpiresAt = reissued.ExpiresAt.Add(time.Second)
	if _, err := gate.Consume(ctx, reissued, bindingRequest, fixtureProof("permit", reissued)); !errors.Is(err, ErrDenied) {
		t.Fatalf("consumed a different signed proof under the same permit ID: %v", err)
	}
	otherBindingPermit := effectPermit(order, CreateBinding, 132)
	otherBindingPermit.Intent.BindingPayloadDigest = digest([]byte("replacement credential body"))
	otherRequest := EffectRequest{Intent: otherBindingPermit.Intent, RequestID: otherBindingPermit.RequestID}
	if err := gate.ClaimBindingIssuePermit(ctx, otherBindingPermit, otherRequest, fixtureProof("permit", otherBindingPermit)); err != nil {
		t.Fatalf("denied a fresh request before any dispatch: %v", err)
	}
	otherIssuance := issuanceFor(otherBindingPermit)
	if scoped {
		otherIssuance.Enrollment.MountAccessor = "kv_other_enrollment"
	}
	duplicateToken := otherIssuance
	duplicateToken.AccessorHash = issuance.AccessorHash
	if _, err := record(duplicateToken); !errors.Is(err, ErrConflict) {
		t.Fatalf("assigned the same native token to distinct requests: %v", err)
	}
	if got, err := record(otherIssuance); err != nil || got != otherIssuance {
		t.Fatalf("failed issuance for a fresh unspent request: %v", err)
	}
	resolve(4, CreateBinding)
	if scoped {
		bindingOutcome := receipts[4].Resolution.Outcome
		replacement := bindingOutcome
		replacement.PublishedMaterialDigest = digest([]byte("another material revision"))
		if _, err := gate.Resolve(ctx, replacement, fixtureProof("outcome", replacement)); !errors.Is(err, ErrConflict) {
			t.Fatalf("replaced the original binding source after resolution: %v", err)
		}
		nativeOutcome := receipts[0].Resolution.Outcome
		nativeOutcome.PublishedMaterialDigest = bindingOutcome.PublishedMaterialDigest
		if _, err := gate.Resolve(ctx, nativeOutcome, fixtureProof("outcome", nativeOutcome)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("recognized a binding source digest on a Kubernetes effect: %v", err)
		}
	}
	if _, err := gate.Consume(ctx, otherBindingPermit, otherRequest, fixtureProof("permit", otherBindingPermit)); !errors.Is(err, ErrConflict) {
		t.Fatalf("permitted a second credential body for the same binding: %v", err)
	}
	if _, err := record(otherIssuance); !errors.Is(err, ErrConflict) {
		t.Fatalf("released an issuance retry after binding dispatch: %v", err)
	}
	if scoped {
		foreignPublication := publication
		foreignPublication.Enrollment = otherIssuance.Enrollment
		if _, err := registry.Publish(ctx, order.Key, order.AttemptID, resources, binding, fixtureProof("publication", foreignPublication)); !errors.Is(err, ErrDenied) {
			t.Fatalf("published using a different issuance for the same order: %v", err)
		}
		published, err := publish()
		if err != nil || published.Enrollment != enrollment {
			t.Fatalf("scoped publication did not persist the dispatched issuance enrollment: %+v, %v", published, err)
		}
		read, err := owner.FindBinding(ctx, scope, binding.SourceID, binding.LogicalVersion)
		if err != nil || read != published {
			t.Fatalf("scoped publication lost its WAL-confirmed enrollment: %+v, %v", read, err)
		}
		status, err := owner.ReadProviderOrderStatus(ctx, order.Key)
		if err != nil || status.BindingPublishedMaterialDigest != receipts[4].Resolution.Outcome.PublishedMaterialDigest ||
			status.BindingPayloadDigest != bindingPermit.Intent.BindingPayloadDigest {
			t.Fatalf("publication status lost the material commitment or original HMAC: %v", err)
		}
		modified := published
		modified.Enrollment = otherIssuance.Enrollment
		if got, err := modified.sourceDigest(); err != nil || got == published.SourceDigest {
			t.Fatalf("source digest failed to commit to enrollment: %v", err)
		}
		modified = published
		modified.Vault.Namespace += "/another"
		if got, err := modified.sourceDigest(); err != nil || got == published.SourceDigest {
			t.Fatalf("source digest failed to commit to the physical endpoint: %v", err)
		}
		return
	}
	closeOnVerify = true
	if _, err := publish(); !errors.Is(err, ErrDenied) {
		t.Fatalf("published after a concurrent closure: %v", err)
	}
	if got, err := gate.FindBindingIssuance(ctx, order, issuance.RequestID); err != nil || got != issuance {
		t.Fatalf("closure hid the historical winning issuance: %v", err)
	}
	if _, err := record(issuance); !errors.Is(err, ErrDenied) {
		t.Fatalf("released an issuance retry on a closed order: %v", err)
	}
	if snapshot, err := registry.Find(ctx, order.Key); err != nil || snapshot.Publication != nil {
		t.Fatalf("a closed order published a binding: %+v %v", snapshot, err)
	}
}

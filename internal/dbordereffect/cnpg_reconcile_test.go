// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestCNPGReconcileExactOrderAndCurrentResourceReport(t *testing.T) {
	f := newCNPGReconcileFixture(t)
	reconciler := f.reconciler()
	fact, proof, err := reconciler.Reconcile(t.Context(), f.accepted)
	wantWrites := []dborderowner.EffectOperation{
		dborderowner.CreateCluster, dborderowner.CreateMigrationRole, dborderowner.CreateRuntimeRole, dborderowner.CreateDatabase,
	}
	if err != nil || fact == nil || !bytes.Equal(proof, []byte("fixture resource closure")) || !slices.Equal(f.writes, wantWrites) ||
		f.freezeCalls != 1 || f.outcomes != 4 || f.resourceReports != 1 {
		t.Fatalf("exact reconcile failed, writes=%v outcomes=%d resource reports=%d freezes=%d err=%v",
			f.writes, f.outcomes, f.resourceReports, f.freezeCalls, err)
	}
	if fact.Resources != (dborderowner.Resources{
		ClusterID: f.namespace.ClusterID, NamespaceUID: f.namespace.NamespaceUID,
		DatabaseClusterUID: uid(600), DatabaseUID: uid(601), RuntimeRoleUID: uid(603),
	}) {
		t.Fatal("resource report did not pin the exact live CNPG resource identities")
	}
	for _, op := range wantWrites {
		if f.observations[op] != 2 {
			t.Fatalf("operation %s lacks one live observation and final recheck", op)
		}
	}
	replayed, _, err := f.reconciler().Reconcile(t.Context(), f.accepted)
	if err != nil || replayed == nil || *replayed != *fact || !slices.Equal(f.writes, wantWrites) || f.outcomes != 4 || f.resourceReports != 2 {
		t.Fatalf("read-only reconcile changed WAL or physical work, writes=%v outcomes=%d reports=%d err=%v",
			f.writes, f.outcomes, f.resourceReports, err)
	}
}

func TestCNPGReconcileQualifiesAnAcceptedOrderBeforeItsFirstFreeze(t *testing.T) {
	f := newCNPGReconcileFixture(t)
	r := f.reconciler()
	var preparations int
	r.prepareQualification = func(_ context.Context, order dborderowner.EffectOrder) error {
		preparations++
		if order != f.order || f.freezeCalls != 0 || len(f.writes) != 0 {
			t.Fatal("qualification did not receive the exact accepted, unfrozen order")
		}
		if preparations == 1 {
			return dborderowner.ErrUnavailable
		}
		return nil
	}
	if _, _, err := r.Reconcile(t.Context(), f.accepted); !errors.Is(err, dborderowner.ErrUnavailable) ||
		f.freezeCalls != 0 || len(f.writes) != 0 {
		t.Fatalf("an unavailable qualifier allowed plan freezing or writes: %v", err)
	}
	for range 2 {
		if fact, _, err := r.Reconcile(t.Context(), f.accepted); err != nil || fact == nil {
			t.Fatalf("qualified order did not reconcile or recover: %v", err)
		}
	}
	if preparations != 2 || f.freezeCalls != 1 || len(f.writes) != cnpgResourceCount {
		t.Fatalf("recovery repeated preparation or native effects: preparations=%d, freezes=%d, writes=%v", preparations, f.freezeCalls, f.writes)
	}
}

func TestCNPGReconcileUnconfirmedAdmissionBlocksSecondSend(t *testing.T) {
	f := newCNPGReconcileFixture(t)
	f.dropBeforeAdmission = true
	for range 2 {
		fact, proof, err := f.reconciler().Reconcile(t.Context(), f.accepted)
		if err != nil || fact != nil || proof != nil || len(f.writes) != 1 || f.outcomes != 0 {
			t.Fatalf("ambiguous pre-admission write was not held, writes=%v outcomes=%d err=%v", f.writes, f.outcomes, err)
		}
	}
	// The recovery authority has proved non-admission and durably retired the
	// original attempt. Reconcile itself never calls a retirement port.
	old := f.attempts[dborderowner.CreateCluster]
	old.RetiredAt = old.ReservedAt.Add(time.Millisecond)
	f.attempts[dborderowner.CreateCluster] = old
	f.dropBeforeAdmission = false
	fact, _, err := f.reconciler().Reconcile(t.Context(), f.accepted)
	if err != nil || fact == nil || len(f.writes) != 5 || f.writes[0] != f.writes[1] ||
		f.records[dborderowner.CreateCluster].Dispatch.Permit.CNPGAttemptID == old.CNPGAttemptID {
		t.Fatalf("new exact attempt did not start after confirmed retirement, writes=%v err=%v", f.writes, err)
	}
}

func TestCNPGReconcileAdmittedWriteRequiresLiveOutcomeBeforeProgress(t *testing.T) {
	f := newCNPGReconcileFixture(t)
	f.disableObservation = dborderowner.CreateCluster
	fact, proof, err := f.reconciler().Reconcile(t.Context(), f.accepted)
	if !errors.Is(err, ErrUnresolvedCNPGCreate) || fact != nil || proof != nil || len(f.writes) != 1 || f.outcomes != 0 {
		t.Fatalf("failing observation authorized downstream work, writes=%v outcomes=%d err=%v", f.writes, f.outcomes, err)
	}
	f.disableObservation = ""
	fact, _, err = f.reconciler().Reconcile(t.Context(), f.accepted)
	if err != nil || fact == nil || len(f.writes) != 4 || f.writes[0] != dborderowner.CreateCluster || f.outcomes != 4 {
		t.Fatalf("existing admission was not recovered exactly, writes=%v outcomes=%d err=%v", f.writes, f.outcomes, err)
	}
}

func TestCNPGReconcileRejectsUnapprovedPlanAndFinalUIDDrift(t *testing.T) {
	t.Run("unapproved final manifest blocks the first write", func(t *testing.T) {
		f := newCNPGReconcileFixture(t)
		f.objects[cnpgDatabaseIndex].Object = fixtureBody(f.objects[cnpgDatabaseIndex].Target, `{"different":true}`)
		fact, proof, err := f.reconciler().Reconcile(t.Context(), f.accepted)
		if !errors.Is(err, dborderowner.ErrDenied) || fact != nil || proof != nil || len(f.writes) != 0 || f.outcomes != 0 || f.resourceReports != 0 {
			t.Fatalf("mismatched plan started physical effects, writes=%v err=%v", f.writes, err)
		}
	})
	t.Run("final live read cannot substitute the original UID", func(t *testing.T) {
		f := newCNPGReconcileFixture(t)
		f.changeFinalUID = true
		fact, proof, err := f.reconciler().Reconcile(t.Context(), f.accepted)
		if !errors.Is(err, ErrUnresolvedCNPGCreate) || fact != nil || proof != nil || len(f.writes) != 4 || f.resourceReports != 0 {
			t.Fatalf("stale UID reached resource signing, writes=%v reports=%d err=%v", f.writes, f.resourceReports, err)
		}
	})
}

type cnpgReconcileFixture struct {
	t               *testing.T
	namespace       NamespaceTarget
	writer          WriterIdentity
	accepted        dborderowner.AcceptedOrder
	order           dborderowner.EffectOrder
	frozen          dborderowner.FrozenEffectPlan
	objects         []CNPGCreateObject
	plans           map[CreateTarget]CreatePlan
	records         map[dborderowner.EffectOperation]dborderowner.EffectRecord
	attempts        map[dborderowner.EffectOperation]dborderowner.CNPGCreateAttempt
	observations    map[dborderowner.EffectOperation]int
	writes          []dborderowner.EffectOperation
	outcomes        int
	resourceReports int
	freezeCalls     int

	dropBeforeAdmission bool
	disableObservation  dborderowner.EffectOperation
	changeFinalUID      bool
}

func newCNPGReconcileFixture(t *testing.T) *cnpgReconcileFixture {
	t.Helper()
	base := fixtureTarget()
	order := dborderowner.EffectOrder{Key: dborderowner.Key{Scope: base.Scope, RequestID: "notes"}, AttemptID: uid(101), DecisionID: uid(102)}
	f := &cnpgReconcileFixture{t: t, namespace: base.NamespaceTarget, order: order,
		writer:   WriterIdentity{Username: "system:serviceaccount:db-infra:effect-writer", UID: uid(103)},
		accepted: dborderowner.AcceptedOrder{Admission: dborderowner.Admission{Key: order.Key, AttemptID: order.AttemptID, DecisionID: order.DecisionID}},
		plans:    make(map[CreateTarget]CreatePlan), records: make(map[dborderowner.EffectOperation]dborderowner.EffectRecord),
		attempts: make(map[dborderowner.EffectOperation]dborderowner.CNPGCreateAttempt), observations: make(map[dborderowner.EffectOperation]int)}
	plan := dborderowner.EffectPlan{Order: order}
	for index, address := range []struct{ kind, name string }{
		{"Cluster", "notes-cluster"}, {"Database", "notes-db"}, {"DatabaseRole", "notes-migration"}, {"DatabaseRole", "notes-runtime"},
	} {
		target := CreateTarget{NamespaceTarget: base.NamespaceTarget, Kind: address.kind, Name: address.name, Resource: cnpgResource(address.kind)}
		operation := cnpgRegistryOrder[index]
		object := fixtureBody(target, `{"approved":true}`)
		digest, err := CreateBodyDigest(target, object)
		if err != nil {
			t.Fatal(err)
		}
		plan.Operations = append(plan.Operations, dborderowner.EffectDescriptor{Operation: operation,
			TargetDigest: TargetDigest(target, operation), PlanDigest: digest, Principal: f.writer.Username, PrincipalUID: f.writer.UID})
		f.objects = append(f.objects, CNPGCreateObject{Operation: operation, Target: target, Object: object})
	}
	plan.Operations = append(plan.Operations, dborderowner.EffectDescriptor{Operation: dborderowner.CreateBinding,
		TargetDigest: domainDigest("fixture", []byte("binding target")), PlanDigest: domainDigest("fixture", []byte("binding plan")),
		Principal: f.writer.Username, PrincipalUID: f.writer.UID})
	digest, err := dborderowner.CanonicalEffectPlanDigest(plan)
	if err != nil {
		t.Fatal(err)
	}
	f.frozen = dborderowner.FrozenEffectPlan{Plan: plan, Digest: digest, FrozenAt: time.Now().UTC()}
	for index, object := range f.objects {
		descriptor := plan.Operations[index]
		f.plans[object.Target] = CreatePlan{Order: order, Writer: f.writer, Operation: descriptor.Operation,
			TargetDigest: descriptor.TargetDigest, PlanDigest: descriptor.PlanDigest, ProviderPlanDigest: digest}
	}
	return f
}

func (f *cnpgReconcileFixture) reconciler() *CNPGReconciler {
	return &CNPGReconciler{journal: f, namespace: f.namespace, writer: f.writer, create: f.create, observe: f.observe,
		resolveObjects: func(_ context.Context, _ dborderowner.EffectOrder) ([]CNPGCreateObject, error) { return f.objects, nil },
		resolvePlan: func(_ context.Context, target CreateTarget, _ WriterIdentity) (CreatePlan, error) {
			return f.plans[target], nil
		},
		signOutcome: func(_ context.Context, _ CNPGCreateObservation) ([]byte, error) {
			f.outcomes++
			return []byte("fixture outcome"), nil
		},
		signResources: func(_ context.Context, resources CNPGResourceEvidence) ([]byte, error) {
			f.resourceReports++
			for index, operation := range cnpgRegistryOrder {
				record := f.records[operation]
				if record.Resolution == nil || resources.Attestation.Effects[index] != (dborderowner.AppliedEffect{
					Dispatch: record.Dispatch, Resolution: *record.Resolution,
				}) || resources.Observations[index].Outcome != record.Resolution.Outcome {
					f.t.Fatal("resource signer received missing or misordered evidence")
				}
			}
			if resources.Attestation.Effects[4] != (dborderowner.AppliedEffect{}) || resources.Attestation.Publication != (dborderowner.PublicationAttestation{}) {
				f.t.Fatal("resource proof included a binding effect")
			}
			return []byte("fixture resource closure"), nil
		}}
}

func (f *cnpgReconcileFixture) FreezePlan(_ context.Context, _ dborderowner.EffectOrder) (dborderowner.FrozenEffectPlan, error) {
	f.freezeCalls++
	return f.frozen, nil
}

func (f *cnpgReconcileFixture) FindFrozenPlan(_ context.Context, _ dborderowner.EffectOrder) (dborderowner.FrozenEffectPlan, error) {
	if f.freezeCalls == 0 {
		return dborderowner.FrozenEffectPlan{}, dborderowner.ErrNotFound
	}
	return f.frozen, nil
}

func (f *cnpgReconcileFixture) Find(_ context.Context, _ dborderowner.EffectOrder, operation dborderowner.EffectOperation) (dborderowner.EffectRecord, error) {
	record, ok := f.records[operation]
	if !ok {
		return record, dborderowner.ErrNotFound
	}
	return record, nil
}

func (f *cnpgReconcileFixture) FindCNPGCreateAttempt(_ context.Context, _ dborderowner.EffectOrder,
	operation dborderowner.EffectOperation,
) (dborderowner.CNPGCreateAttempt, error) {
	attempt, ok := f.attempts[operation]
	if !ok {
		return attempt, dborderowner.ErrNotFound
	}
	return attempt, nil
}

func (f *cnpgReconcileFixture) Resolve(_ context.Context, outcome dborderowner.EffectOutcome, proof []byte) (dborderowner.EffectResolution, error) {
	if !bytes.Equal(proof, []byte("fixture outcome")) {
		f.t.Fatal("journal was given a proof outside of the outcome signer")
	}
	resolution := dborderowner.EffectResolution{Outcome: outcome, ProofDigest: domainDigest("fixture", proof), ResolvedAt: time.Now().UTC()}
	record := f.records[outcome.Intent.Operation]
	record.Resolution = &resolution
	f.records[outcome.Intent.Operation] = record
	return resolution, nil
}

func (f *cnpgReconcileFixture) create(_ context.Context, order dborderowner.EffectOrder, target CreateTarget,
	operation dborderowner.EffectOperation, _ []byte,
) error {
	if order != f.order {
		f.t.Fatal("writer received a different admitted order")
	}
	if active := f.attempts[operation]; active.CNPGAttemptID != "" && active.RetiredAt.IsZero() {
		f.t.Fatal("writer was reached while the previous attempt was active")
	}
	for _, previous := range f.writes {
		if previous != operation && f.records[previous].Resolution == nil {
			f.t.Fatal("another operation was dispatched before resolving its prerequisite")
		}
	}
	f.writes = append(f.writes, operation)
	attempt := dborderowner.CNPGCreateAttempt{Intent: f.plans[target].intent(), CNPGAttemptID: uid(200 + len(f.writes)), ReservedAt: time.Now().UTC()}
	f.attempts[operation] = attempt
	if f.dropBeforeAdmission {
		return ErrUnconfirmedCNPGCreate
	}
	nativeUID := uid(300 + len(f.writes))
	permit := dborderowner.EffectPermit{ID: uid(400 + len(f.writes)), RequestID: nativeUID, Intent: attempt.Intent,
		CNPGAttemptID: attempt.CNPGAttemptID, ExpiresAt: time.Now().UTC().Add(time.Minute)}
	f.records[operation] = dborderowner.EffectRecord{Dispatch: dborderowner.EffectDispatch{Permit: permit, RequestID: nativeUID,
		ProofDigest: domainDigest("fixture", []byte("permit")), ConsumedAt: time.Now().UTC()}}
	return nil
}

func (f *cnpgReconcileFixture) observe(_ context.Context, _ CreateTarget, _ dborderowner.EffectOrder,
	operation dborderowner.EffectOperation,
) (CNPGCreateObservation, error) {
	dispatch := f.records[operation].Dispatch
	if operation == f.disableObservation || dispatch.RequestID == "" {
		return CNPGCreateObservation{}, ErrUnresolvedCNPGCreate
	}
	f.observations[operation]++
	index := slices.Index(cnpgRegistryOrder[:], operation)
	objectUID := uid(600 + index)
	if f.changeFinalUID && operation == dborderowner.CreateCluster && f.observations[operation] > 1 {
		objectUID = uid(699)
	}
	return CNPGCreateObservation{Outcome: dborderowner.EffectOutcome{Intent: dispatch.Permit.Intent, PermitID: dispatch.Permit.ID,
		RequestID: dispatch.RequestID, Disposition: dborderowner.EffectApplied, NativeDigest: domainDigest("fixture", []byte(objectUID))},
		AuditID: uid(500 + index), ObjectUID: objectUID, CompletedAt: dispatch.ConsumedAt}, nil
}

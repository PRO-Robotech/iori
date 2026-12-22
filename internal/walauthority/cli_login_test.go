// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"context"
	"encoding/json"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/store"
)

type cliGrantObserver struct {
	streamObserverFunc
	oid             atomic.Uint32
	reconciliations atomic.Int32
}

func (o *cliGrantObserver) observeReadinessStreams(ctx context.Context, a Admission) ([]StreamObservation, error) {
	o.reconciliations.Add(1)
	streams, err := stableTestStream(ctx, a)
	streams[0].Grants = DatabaseGrants{{Contract: store.ContractCLILogin, DatabaseOID: o.oid.Load(),
		LoginOID: 16502, ObservedAt: streams[0].ObservedAt}}
	return streams, err
}

func TestCLILoginAdmissionRequiresPublishedDatabaseOnBothCalls(t *testing.T) {
	ctx := t.Context()
	a := kindAddressRefreshTestAdmission()
	reader := admissionReaderFunc(func(context.Context, string) (Admission, error) { return a, nil })
	observer := &cliGrantObserver{streamObserverFunc: stableTestStream}
	engine, release, err := newKindVerificationEngine(ctx, testInstallation, defaultTimeout,
		func(context.Context) (AdmissionReader, StreamObserver, func() error, error) {
			return reader, observer, func() error { return nil }, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = release() })
	engine.readiness = &ownerReadiness{ctx: ctx, changed: make(chan struct{})}
	cfg := testOwnerConfig()
	cfg.Profile = ProfileKindSingleNode
	api := testKindPublicationAPI(t, cfg, engine.answerKindObservation)
	client := testClientForProfile(t, cfg.Profile, api.ServeHTTP)
	if client.ForDatabaseContract(store.ContractCLILogin, 0, 16502) != nil || client.ForDatabaseContract(store.ContractCLILogin, 16401, 0) != nil || client.ForDatabaseContract("other", 16401, 16502) != nil {
		t.Fatal("accepted zero database OID")
	}
	sessions := client.ForDatabaseContract(store.ContractCLILogin, 16401, 16502)
	boundary := store.WALBoundary{Primary: a.Primary, InsertLSN: "A/FFFFFFF0"}
	denied := func(reason string) {
		t.Helper()
		before := observer.reconciliations.Load()
		if _, err := sessions.Open(ctx, a.Primary); err == nil {
			t.Fatalf("opened CLI sessions with %s", reason)
		}
		if observer.reconciliations.Load() != before {
			t.Fatal("request triggered a catalog observation")
		}
		if _, err := client.Open(ctx, a.Primary); err != nil {
			t.Fatalf("ordinary WAL failed with %s: %v", reason, err)
		}
	}
	publish := func(oid uint32) {
		t.Helper()
		observer.oid.Store(oid)
		engine.reconcileReadiness(ctx)
		if engine.readiness.publication.admission != a {
			t.Fatal("ordinary WAL publication unavailable")
		}
	}
	open := func() store.WALApproval {
		t.Helper()
		approval, err := sessions.Open(ctx, a.Primary)
		if err != nil {
			t.Fatalf("open CLI session: %v", err)
		}
		return approval
	}
	denied("no publication")
	publish(0)
	denied("migration pending")
	publish(16402)
	denied("another database")
	publish(16401)
	approval := open()
	if err := sessions.Confirm(ctx, approval, boundary); err != nil {
		t.Fatal(err)
	}
	publish(0)
	if err := sessions.Confirm(ctx, approval, boundary); err == nil {
		t.Fatal("confirmed after grant withdrawal")
	}
	publish(16401)
	engine.mu.Lock()
	// The CNPG placement check finished now, after the earlier ACL snapshot expired.
	engine.readiness.publication.grants[0].ObservedAt = time.Now().Add(-readinessMaxAge)
	engine.readiness.publication.observedAt = time.Now()
	engine.mu.Unlock()
	denied("stale grants and a fresh WAL sample")
	publish(16401)
	engine.mu.Lock()
	engine.readiness.publication.grants[0].ObservedAt = time.Time{}
	engine.mu.Unlock()
	denied("no catalog timestamp")
	publish(16401)
	engine.mu.Lock()
	engine.readiness.publication.grants[0].ObservedAt = engine.readiness.publication.observedAt.Add(time.Millisecond)
	engine.mu.Unlock()
	denied("catalog timestamp after WAL recheck")
	publish(16401)
	engine.mu.Lock()
	engine.readiness.publication.primary.Timeline = "00000035"
	engine.mu.Unlock()
	denied("another primary")
	publish(16401)
	engine.mu.Lock()
	engine.readiness.publication.admission.Generation++
	engine.mu.Unlock()
	denied("another generation")
	publish(16401)
	if err := sessions.Confirm(ctx, open(), boundary); err != nil {
		t.Fatalf("restored CLI grant: %v", err)
	}
}

func TestCLILoginAdmissionWireScope(t *testing.T) {
	packet := testOwnerPacket(openPhase)
	packet.Phase = contractOpenPhase
	packet.wireContract = wireContract{Contract: store.ContractCLILogin, DatabaseOID: "16401", LoginOID: "16502"}
	accept := func(p wireRequest, want bool) {
		t.Helper()
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := decodeWALRequestFields(raw); ok != want {
			t.Fatalf("accepted=%t for phase %q and OID %q", ok, p.Phase, p.DatabaseOID)
		}
	}
	accept(packet, true)
	for _, oid := range []string{"", "0", "016401", "4294967296", "-1", "1.2"} {
		bad := packet
		bad.DatabaseOID = oid
		accept(bad, false)
		bad = packet
		bad.LoginOID = oid
		accept(bad, false)
	}
	for _, contract := range []store.DatabaseContract{"", "other", "CLI-login"} {
		bad := packet
		bad.Contract = contract
		accept(bad, false)
	}
	for _, phase := range []string{openPhase, confirmPhase, readinessPhase, contractConfirmPhase} {
		bad := packet
		bad.Phase = phase
		accept(bad, false)
	}
	now := time.Now()
	reply := wireResponse{wireContract: packet.wireContract, ContractObservedAt: now.UTC().Format(time.RFC3339Nano)}
	if !reply.matchesContract(packet, now) {
		t.Fatal("current grant rejected")
	}
	if reply.matchesContract(packet, now.Add(readinessMaxAge)) || reply.matchesContract(packet, now.Add(-time.Second)) ||
		reply.matchesContract(testOwnerPacket(openPhase), now) {
		t.Fatal("stale, future, or unrelated grant accepted")
	}
	for _, scope := range []wireContract{
		{Contract: store.ContractCLILogin, DatabaseOID: "16401", LoginOID: "16503"},
		{Contract: store.ContractFenceReader, DatabaseOID: "16401", LoginOID: "16502"},
	} {
		bad := reply
		bad.wireContract = scope
		if bad.matchesContract(packet, now) {
			t.Fatal("accepted another login or contract")
		}
	}
	reply.DatabaseOID = "16402"
	if reply.matchesContract(packet, now) {
		t.Fatal("response accepted another database")
	}
	owner := mustTestOwner(t, testOwnerConfig(), admissionReaderFunc(stableTestAdmission), streamObserverFunc(stableTestStream))
	client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		owner.ServeHTTP(w, r)
	})
	if _, err := client.ForDatabaseContract(store.ContractCLILogin, 16401, 16502).Open(t.Context(), testPrimary()); err == nil {
		t.Fatal("ordinary owner without readiness granted CLI access")
	}
}

func TestContractAdmissionMatchesOnlyEnrolledComponents(t *testing.T) {
	dedicated := map[store.DatabaseContract]string{
		store.ContractJobMigrationReader:  MigrationStageIssuerRole,
		store.ContractVaultRoute:          "vaultRoute",
		store.ContractVaultWorkloadGuard:  "vaultWorkloadGuard",
		store.ContractProjectionReader:    "projectionProof",
		store.ContractFenceReader:         "workloadFenceReadback",
		store.ContractDeploymentAdmission: "workloadFenceReadback",
		store.ContractWorkloadSnapshot:    "workloadReadback",
		store.ContractBindingLease:        "leaseSigner",
	}
	proxy := map[store.DatabaseContract]bool{
		store.ContractJobPod: true, store.ContractJobActivation: true, store.ContractJobMigration: true,
		store.ContractVaultRoute: true, store.ContractVaultWorkloadGuard: true,
		store.ContractProjectionReader: true, store.ContractFenceReader: true,
		store.ContractDeploymentAdmission: true, store.ContractWorkloadSnapshot: true,
		store.ContractJobReceiptWrite: true, store.ContractJobReceiptRead: true, store.ContractJobPlan: true,
	}
	if ValidPinnedCallerRole("projectionReconciler") {
		t.Fatal("retired ACL controller WAL role is still installable")
	}
	for _, role := range []string{"proxy", "leaseSigner", MigrationStageIssuerRole, QualificationCaptureRole, "workloadReadback", "workloadFenceReadback", "projectionProof", "vaultRoute", "vaultWorkloadGuard", "assignmentController", WorkloadPlanCallerRole} {
		if !ValidPinnedCallerRole(role) {
			t.Fatal("uninstallable WAL role", role)
		}
		owner := walPublication{config: OwnerConfig{AllowedCallers: []OwnerCaller{{Role: role}}}}
		for _, check := range databaseGrantChecks {
			scope := wireContract{Contract: check.contract, DatabaseOID: "16401", LoginOID: "16502"}
			want := dedicated[scope.Contract] == role || (role == "proxy" && proxy[scope.Contract]) ||
				scope.Contract == store.ContractWorkloadPlan && (role == "assignmentController" || role == WorkloadPlanCallerRole)
			if owner.allowsContract(1, scope) != want || owner.allowsContract(0, scope) != (scope.Contract == store.ContractCLILogin || scope.Contract == store.ContractJobOutcome ||
				scope.Contract == store.ContractAPIRuntime || scope.Contract == store.ContractAPIReport) ||
				owner.allowsContract(-1, scope) || owner.allowsContract(2, scope) {
				t.Errorf("role %q contract %q: incorrect caller binding", role, scope.Contract)
			}
		}
	}
}

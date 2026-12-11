// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp_test

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/jackc/pgx/v5"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/placementseal"
	"github.com/PRO-Robotech/iori/internal/rolloutbridge"
	"github.com/PRO-Robotech/iori/internal/rolloutsampler"
	"github.com/PRO-Robotech/iori/internal/routeeffectapi"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestD6RetiredRouteLedgerReportStatus(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	ctx := t.Context()
	const database, ledgerDB = "iori_d6_native_retirement", "iori_d6_native_route_ledger"
	const apiRole, plannerRole, ledgerRole = "iori_d6_native_api", "iori_d6_native_planner", "iori_d6_native_route"
	const readerRole, collectorRole = "iori_d6_native_reader", "iori_d6_native_collector"
	const foreignReaderRole, foreignCollectorRole = "iori_d6_native_foreign_reader", "iori_d6_native_foreign_collector"
	const activeReaderRole, activeCollectorRole = "iori_d6_native_active_reader", "iori_d6_native_active_collector"
	roles := []struct{ name, group string }{
		{apiRole, "iori_runtime"}, {plannerRole, "iori_placement_runtime"}, {ledgerRole, "iori_route_runtime"},
		{readerRole, "iori_route_snapshot_reader"}, {collectorRole, "iori_route_snapshot_collector"},
		{foreignReaderRole, "iori_route_snapshot_reader"}, {foreignCollectorRole, "iori_route_snapshot_collector"},
		{activeReaderRole, "iori_route_active_reader"}, {activeCollectorRole, "iori_route_active_collector"},
	}
	cluster := testPool(t, socket, "iori_dl01_admin")
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		names := make([]string, 0, len(roles))
		for _, role := range roles {
			names = append(names, pgx.Identifier{role.name}.Sanitize())
		}
		if _, err := cluster.Exec(cleanup, "DROP ROLE IF EXISTS "+strings.Join(names, ", ")); err != nil {
			t.Errorf("drop retirement fixture roles: %v", err)
		}
	})
	admin := newTestDatabase(t, socket, database)
	mustExec(t, cluster, "CREATE DATABASE "+ledgerDB)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(cleanup, "DROP DATABASE "+ledgerDB); err != nil {
			t.Errorf("drop route ledger fixture database: %v", err)
		}
	})
	ledgerAdmin := testPoolInDB(t, socket, "iori_dl01_admin", ledgerDB)
	mustExec(t, cluster, `DO $$ BEGIN
		PERFORM pg_advisory_xact_lock(20261205160000);
		IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'iori_placement_runtime') THEN
			CREATE ROLE iori_placement_runtime NOLOGIN;
		END IF;
		PERFORM pg_advisory_xact_lock(20261205170000);
		IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'iori_route_runtime') THEN
			CREATE ROLE iori_route_runtime NOLOGIN;
		END IF;
		IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'iori_route_snapshot_reader') THEN
			CREATE ROLE iori_route_snapshot_reader NOLOGIN;
		END IF;
		IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'iori_route_snapshot_collector') THEN
			CREATE ROLE iori_route_snapshot_collector NOLOGIN;
		END IF;
		IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'iori_route_active_reader') THEN
			CREATE ROLE iori_route_active_reader NOLOGIN;
		END IF;
		IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'iori_route_active_collector') THEN
			CREATE ROLE iori_route_active_collector NOLOGIN;
		END IF;
	END $$`)
	for _, role := range roles {
		mustExec(t, cluster, "CREATE ROLE "+pgx.Identifier{role.name}.Sanitize()+" LOGIN IN ROLE "+pgx.Identifier{role.group}.Sanitize())
	}
	placementSQL, err := os.ReadFile("../../deploy/postgresql/20261205160000_placement_bindings.sql")
	if err != nil {
		t.Fatal(err)
	}
	ledgerSQL, err := os.ReadFile("../../deploy/postgresql/20261205170000_route_ledger.sql")
	if err != nil {
		t.Fatal(err)
	}
	mustExec(t, admin, string(placementSQL), pgx.QueryExecModeSimpleProtocol)
	mustExec(t, ledgerAdmin, string(ledgerSQL), pgx.QueryExecModeSimpleProtocol)
	mustExec(t, admin, "GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_placement_runtime")
	mustExec(t, ledgerAdmin, `GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system()
		TO iori_route_runtime, iori_route_snapshot_reader, iori_route_snapshot_collector,
		iori_route_active_reader, iori_route_active_collector`)
	mustExec(t, admin, `INSERT INTO iori.applications (account_id, project_id, application_id, name, confirmed)
		VALUES ($1,$2,$3,'native-retirement',true)`, fixtureAccount, fixtureProject, fixtureApplication)
	mustExec(t, admin, `INSERT INTO iori.environments (account_id, project_id, application_id, environment_id, name, confirmed)
		VALUES ($1,$2,$3,$4,'staging',true)`, fixtureAccount, fixtureProject, fixtureApplication, fixtureEnvironment)

	auth := &assignmentAuthorities{testAuthorities: new(testAuthorities)}
	ledgerConfig := testPoolInDB(t, socket, ledgerRole, ledgerDB).Config()
	seals, err := placementseal.Open(ctx, testPoolInDB(t, socket, plannerRole, database).Config(), auth)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(seals.Close)
	const reader = "spiffe://fixture.iori/services/iori-retired-route"
	const placementPeer = "spiffe://fixture.iori/owners/placement"
	const routePeer = "spiffe://fixture.iori/owners/retired-route"
	const activeRoutePeer = "spiffe://fixture.iori/owners/active-route"
	const activeCollectorPeer = "spiffe://fixture.iori/controller/active-route"
	const poolPlacementReader = "spiffe://fixture.iori/route-effect/placement"
	const poolWorkloadReader = "spiffe://fixture.iori/route-effect/workload"
	const workloadPeer = "spiffe://fixture.iori/owners/workload"
	const routeVersion = "v1"
	const componentID = "catalog"
	const endpoint = "https://catalog.example.test/"
	routeA := store.FenceTarget{Kind: "routes", TargetID: fixtureRouteA}
	routeB := store.FenceTarget{Kind: "routes", TargetID: fixtureRouteB}
	workload := store.FenceTarget{Kind: "workloads", TargetID: "fixture-owner-a"}
	targets, digest, ok := store.CanonicalFenceTargets([]store.FenceTarget{routeA, routeB, workload})
	if !ok {
		t.Fatal("invalid native placement fixture")
	}
	address := store.Address{AccountID: fixtureAccount, ProjectID: fixtureProject, ApplicationID: fixtureApplication, EnvironmentID: fixtureEnvironment}
	scope := routeledger.Scope{InstallationID: fenceAudience, TargetID: routeA.TargetID, Address: address,
		RouteID: fixtureRouteA, RouteVersion: routeVersion}
	bindObserver := func(binding routeledger.Scope, readerLogin, collectorLogin string) {
		t.Helper()
		body, err := json.Marshal(binding)
		if err != nil {
			t.Fatal(err)
		}
		mustExec(t, ledgerAdmin, `INSERT INTO iori_route.snapshot_access (login_oid, scope, controller_id)
			VALUES ($1::text::regrole::oid, $3::jsonb, NULL), ($2::text::regrole::oid, $3::jsonb, $4)`,
			readerLogin, collectorLogin, body, controllerA)
	}
	openObserver := func(binding routeledger.Scope, readerLogin, collectorLogin string) *routeledger.RetiredStore {
		t.Helper()
		bindObserver(binding, readerLogin, collectorLogin)
		observer, err := routeledger.OpenRetired(ctx, testPoolInDB(t, socket, readerLogin, ledgerDB).Config(),
			testPoolInDB(t, socket, collectorLogin, ledgerDB).Config(), auth, binding, controllerA)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(observer.Close)
		return observer
	}
	observer := openObserver(scope, readerRole, collectorRole)
	bindObserver(scope, activeReaderRole, activeCollectorRole)
	activeReaderConfig := testPoolInDB(t, socket, activeReaderRole, ledgerDB).Config()
	activeConfig := routeledger.ActiveStoreConfig{Scope: scope, ComponentID: componentID, Endpoint: endpoint}
	activeReader, err := routeledger.OpenActive(ctx, activeReaderConfig, nil, auth, activeConfig)
	if err != nil {
		t.Fatalf("open scoped active route reader: %v", err)
	}
	t.Cleanup(activeReader.Close)
	profile := effectreadback.FixedPlacementProfile{
		Address: effectreadback.FixedPlacementAddress(address),
		Readers: []string{reader, poolPlacementReader}, Controllers: []string{controllerA}, Targets: targets, WorkloadTargetID: workload.TargetID,
		Routes: []effectreadback.FixedPlacementRoute{
			{RouteID: fixtureRouteA, RouteVersion: routeVersion, TargetID: routeA.TargetID},
			{RouteID: fixtureRouteB, RouteVersion: routeVersion, TargetID: routeB.TargetID},
		},
		RetiredRoutes: []effectreadback.FixedPlacementRetiredRoute{
			{RouteID: fixtureRouteA, RouteVersion: routeVersion, RemovedAtRevision: "2", Generation: "1", SpecRevision: "2"},
			{RouteID: fixtureRouteA, RouteVersion: routeVersion, RemovedAtRevision: "2", Generation: "1", SpecRevision: "3"},
			{RouteID: fixtureRouteB, RouteVersion: routeVersion, RemovedAtRevision: "4", Generation: "1", SpecRevision: "4"},
		},
	}
	placementOwner, err := effectreadback.NewPlacementOwner(ctx, fenceAudience, time.Second,
		[]effectreadback.FixedPlacementProfile{profile}, seals)
	if err != nil {
		t.Fatal(err)
	}
	placement, roots, cert := serveD6MTLSOwner(t, placementPeer, reader, placementOwner.ServeHTTP)
	connection := ownerhttp.Config{Origin: placement.URL, PeerURI: placementPeer, RootCAs: roots,
		ClientCertificate: cert, Timeout: 2 * time.Second}
	auth.planner, err = effectreadback.NewAssignmentPlanner(fenceAudience, connection, targets)
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := effectreadback.NewPlacement(fenceAudience, connection)
	if err != nil {
		t.Fatal(err)
	}
	poolPlacement, poolRoots, poolCert := serveD6MTLSOwner(t, placementPeer, poolPlacementReader, placementOwner.ServeHTTP)
	poolResolver, err := effectreadback.NewPlacement(fenceAudience, ownerhttp.Config{Origin: poolPlacement.URL, PeerURI: placementPeer,
		RootCAs: poolRoots, ClientCertificate: poolCert, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	workloadHistory := d6SnapshotDatabase(t, socket)
	workloadOwnerConfig := func(id, peer string) effectreadback.OwnerConfig {
		t.Helper()
		workloadOwner, err := effectreadback.NewWorkloadOwner(effectreadback.WorkloadOwnerConfig{InstallationID: fenceAudience, CallerURI: peer,
			Scopes: []effectreadback.WorkloadOwnerScope{{AccountID: fixtureAccount, ProjectID: fixtureProject, TargetIDs: []string{workload.TargetID}}},
		}, workloadHistory)
		if err != nil {
			t.Fatal(err)
		}
		server, roots, certificate := serveD6MTLSOwner(t, workloadPeer, peer, workloadOwner.ServeHTTP)
		return effectreadback.OwnerConfig{ID: id, Origin: server.URL, PeerURI: workloadPeer, RootCAs: roots, ClientCertificate: certificate}
	}
	poolEvidence, err := effectreadback.New(effectreadback.Config{
		InstallationID: fenceAudience,
		Owners:         []effectreadback.OwnerConfig{workloadOwnerConfig("pool-workload", poolWorkloadReader)},
		Targets:        []effectreadback.TargetBinding{{Target: workload, OwnerID: "pool-workload"}},
	}, poolResolver)
	if err != nil {
		t.Fatal(err)
	}
	routeOwner, err := effectreadback.NewRetiredRouteOwner(effectreadback.RetiredRouteOwnerConfig{
		Scope: scope, ReaderURI: reader, Timeout: time.Second,
	}, observer)
	if err != nil {
		t.Fatal(err)
	}
	routeServer, routeRoots, routeCert := serveD6MTLSOwner(t, routePeer, reader, routeOwner.ServeHTTP)
	activeRouteOwner, err := effectreadback.NewActiveRouteOwner(effectreadback.ActiveRouteOwnerConfig{
		Scope: scope, ComponentID: componentID, Endpoint: endpoint, ReaderURI: reader,
	}, activeReader)
	if err != nil {
		t.Fatal(err)
	}
	activeServer, activeRoots, activeCert := serveD6MTLSOwner(t, activeRoutePeer, reader, activeRouteOwner.ServeHTTP)
	evidence, err := effectreadback.New(effectreadback.Config{
		InstallationID: fenceAudience,
		Owners: []effectreadback.OwnerConfig{
			{ID: "native-retired-route", Origin: routeServer.URL, PeerURI: routePeer, RootCAs: routeRoots, ClientCertificate: routeCert},
			{ID: "native-active-route", Origin: activeServer.URL, PeerURI: activeRoutePeer, RootCAs: activeRoots, ClientCertificate: activeCert},
			workloadOwnerConfig("native-status-workload", reader),
		},
		Targets:           []effectreadback.TargetBinding{{Target: routeA, OwnerID: "native-active-route"}, {Target: workload, OwnerID: "native-status-workload"}},
		RetirementTargets: []effectreadback.TargetBinding{{Target: routeA, OwnerID: "native-retired-route"}},
	}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	repo, err := store.New(testPoolInDB(t, socket, apiRole, database), auth)
	if err != nil {
		t.Fatal(err)
	}
	fences := newBarrierFixture(t)
	svc := assignmentService(t, repo, auth, fences, service.SpecRules{CurrentVersion: spec.Version2, Normalize: spec.NormalizeV1})
	svc, err = svc.WithRouteReferences(new(routeAuthorityFixture))
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithStatusReports(repo, evidence)
	if err != nil {
		t.Fatal(err)
	}
	public := serveAssignmentHTTPS(t, svc, auth)
	private, _ := serveAssignmentControllers(t, svc, auth)
	controller := ioriv1.NewInternalControllerServiceClient(private)
	declared, err := controllertarget.NewRouteAuthority(scope, retiredRouteTargetReader{controller}, nil)
	if err != nil {
		t.Fatal(err)
	}
	poolAuthority, err := controllertarget.NewRoutePoolAuthority(declared, poolEvidence, workload.TargetID)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := routeledger.OpenWithDeclarations(ctx, ledgerConfig, auth, declared)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ledger.Close)
	signers := make(map[store.FenceTarget]*fenceproof.Signer, len(targets))
	for _, target := range targets {
		signer, err := fenceproof.NewSigner(fenceAudience, target.TargetID, fenceKeyID, fences.signers[target.TargetID],
			[]fenceproof.Scope{{Kind: target.Kind, TargetID: target.TargetID, Mechanism: routeledger.FenceMechanism}})
		if err != nil {
			t.Fatal(err)
		}
		signers[target] = signer
	}
	fenceOwner, err := routeledger.NewFenceOwner(ledger, routeledger.FenceOwnerConfig{
		Scope: scope, ControllerID: controllerA, Authority: declared, PoolAuthority: poolAuthority,
		Verifier: fences.verifier, Signer: signers[routeA],
	})
	if err != nil {
		t.Fatal(err)
	}
	control := serveRetiredRouteControl(t, scope, fenceOwner)

	request := func(method, path, body, key string) httpResult {
		return callHTTP(ctx, public.Client(), public.URL, method, path, body, key, fixtureToken)
	}
	save := func(route string, port int, revision int64) {
		t.Helper()
		env := new(ioriv1.EnvironmentView)
		request(http.MethodGet, environmentPath, "", "").decode(t, env)
		body := replaceBody(routeWebSpec(port, route, routeVersion), env.GetWritePrecondition())
		op := new(operation.Operation)
		request(http.MethodPost, environmentPath+":replaceSpec", body, fmt.Sprintf("native-route-spec-%d", revision)).decode(t, op)
		assertReceipt(t, op, "saved", revision)
	}
	getTarget := func(revision int64) *ioriv1.ControllerTarget {
		t.Helper()
		target, err := controller.GetTarget(barrierActor(ctx, controllerA, ""), &ioriv1.GetTargetRequest{EnvironmentId: fixtureEnvironment})
		if err != nil || target.GetPlanState() != "usable" || target.GetTarget().GetGeneration() != 1 ||
			target.GetTarget().GetRevision() != revision || target.GetProtectedTargetsDigest() != digest {
			t.Fatalf("target at revision %d = %v (%v)", revision, target, err)
		}
		return target
	}
	publishWorkload := func(target *ioriv1.ControllerTarget, backend routeledger.Backend, ready bool, snapshotID string, observed time.Time) {
		t.Helper()
		current := target.GetCurrent()
		component := current.GetSpec().GetComponents()[0]
		fingerprint := current.GetComponentFingerprints()[0]
		image, err := spec.ParseImage(component.GetImage())
		if err != nil || fingerprint.GetComponentId() != component.GetComponentId() {
			t.Fatalf("workload desired image or fingerprint missing: %v", err)
		}
		p := d6InstancesPayload(statusevidence.Instance{InstanceID: backend.PodUID, Generation: target.GetTarget().GetGeneration(),
			Revision: current.GetRevision(), Backend: backend, ImageDigest: image.Digest, RuntimeImageDigest: image.Digest,
			AppliedFingerprint: fingerprint.GetFingerprint()})
		p["instances"].([]map[string]any)[0]["ready"] = ready
		data, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := workloadHistory.PutWorkloadSnapshot(ctx, effectreadback.WorkloadSnapshot{
			WorkloadSelection: effectreadback.WorkloadSelection{InstallationID: fenceAudience, TargetID: workload.TargetID,
				ComponentID: component.GetComponentId(), InstanceIDs: []string{backend.PodUID},
				Scope: statusevidence.Scope{Address: address, AssignmentGeneration: target.GetTarget().GetGeneration(),
					SpecRevision: current.GetRevision(), ProtectedTargetsDigest: target.GetProtectedTargetsDigest()}},
			SnapshotID: snapshotID, MeasuredAt: time.Now().UTC(),
			ValidFrom: observed, ValidThrough: observed, Data: data,
		}); err != nil {
			t.Fatalf("persist workload observation: %v", err)
		}
	}
	var lastPoolObservation time.Time
	poolObservation := func(target *ioriv1.ControllerTarget, backend routeledger.Backend, ready bool) time.Time {
		t.Helper()
		if !lastPoolObservation.IsZero() {
			mustExec(t, ledgerAdmin, "SELECT pg_catalog.pg_sleep_until($1)", lastPoolObservation.Add(time.Millisecond))
		}
		observed := time.Now().UTC().Truncate(time.Millisecond)
		lastPoolObservation = observed
		publishWorkload(target, backend, ready, fmt.Sprintf("pool-workload-%d-%t", target.GetCurrent().GetRevision(), ready), observed)
		return observed
	}
	poolRequest := func(action, id string, fence routeledger.FenceState, backend routeledger.Backend, observation time.Time) retiredRouteControlRequest {
		return retiredRouteControlRequest{Action: action, CommandID: id, ExpectedEdgeVersion: fence.EdgeVersion,
			Pair:       retiredRouteControlPair{Generation: fence.Fence.Generation, Revision: fence.Fence.Revision, TargetsDigest: fence.Fence.TargetsDigest},
			ObservedAt: observation.Format(retiredRouteControlTime), InstanceIDs: []string{backend.PodUID}}
	}
	var previousProofs []retiredRouteControlProof
	openRouteFence := func(target *ioriv1.ControllerTarget) routeledger.FenceState {
		t.Helper()
		pair := retiredRouteControlPair{Generation: target.GetTarget().GetGeneration(),
			Revision: target.GetTarget().GetRevision(), TargetsDigest: target.GetProtectedTargetsDigest()}
		control.post(t, retiredRouteControlRequest{Action: "close-gate", Pair: pair}, http.StatusOK).requireGate(t, pair, false)
		measured := control.post(t, retiredRouteControlRequest{Action: "measure-closed", Pair: pair}, http.StatusOK).Measurement
		if measured == nil || measured.EvidenceRef == "" {
			t.Fatalf("missing closed checkpoint at revision %d: %+v", pair.Revision, measured)
		}
		closedAt, err := time.Parse(retiredRouteControlTime, measured.ClosedAt)
		if err != nil {
			t.Fatal(err)
		}
		observedAt := closedAt.Truncate(time.Millisecond).Add(time.Millisecond)
		mustExec(t, ledgerAdmin, "SELECT pg_catalog.pg_sleep_until($1)", observedAt)
		observedWire := observedAt.Format(retiredRouteControlTime)
		attested := control.post(t, retiredRouteControlRequest{
			Action: "attest-closed", Pair: pair, ObservedAt: observedWire,
		}, http.StatusOK).Proof
		if attested == nil || attested.Target != routeA || attested.Mechanism != routeledger.FenceMechanism ||
			attested.EvidenceRef != measured.EvidenceRef || attested.Attestation == "" {
			t.Fatalf("attestation did not match the closed checkpoint: %+v", attested)
		}
		proofs := []retiredRouteControlProof{*attested}
		for _, other := range targets {
			if other == routeA {
				continue
			}
			ref := "fixture-closed-" + other.TargetID
			signed, err := signers[other].Sign(observedAt, fenceproof.Attempt{
				Address: fenceproof.Address(address), Generation: pair.Generation, Revision: pair.Revision,
				TargetsDigest: pair.TargetsDigest, RequestedAt: closedAt, ObservedAt: observedAt,
				Kind: other.Kind, TargetID: other.TargetID, Mechanism: routeledger.FenceMechanism, EvidenceRef: ref,
			})
			if err != nil {
				t.Fatalf("sign fixture proof for %v: %v", other, err)
			}
			proofs = append(proofs, retiredRouteControlProof{
				Target: other, Mechanism: routeledger.FenceMechanism, EvidenceRef: ref, Attestation: signed,
			})
		}

		open := retiredRouteControlRequest{Action: "open-gate", Pair: pair, ObservedAt: observedWire, Proofs: proofs}
		if pair.Revision == 1 {
			if target.GetTarget().GetMode() != "pending_barrier" {
				t.Fatalf("first assignment was not pending: %v", target.GetTarget())
			}
			control.post(t, open, http.StatusConflict)
			barrier := &ioriv1.BarrierRequest{
				AssignmentGeneration: pair.Generation, DesiredRevision: proto.Int64(pair.Revision),
				ProtectedTargetsDigest: pair.TargetsDigest, ObservedAt: timestamppb.New(observedAt),
			}
			for _, proof := range proofs {
				barrier.Proofs = append(barrier.Proofs, &ioriv1.FenceProof{
					Target:    &ioriv1.FenceTarget{Kind: proof.Target.Kind, TargetId: proof.Target.TargetID},
					Mechanism: proof.Mechanism, EvidenceRef: proof.EvidenceRef, Attestation: proof.Attestation,
				})
			}
			op, err := controller.ReportAssignmentBarrier(barrierActor(ctx, controllerA, "native-route-barrier"),
				&ioriv1.ReportAssignmentBarrierRequest{EnvironmentId: fixtureEnvironment, Barrier: barrier})
			checkBarrierReceipt(t, op, err, pair.Generation)
			if activated := getTarget(pair.Revision).GetTarget(); activated.GetMode() != "active" {
				t.Fatalf("barrier receipt did not activate assignment: %v", activated)
			}
		} else {
			stale := open
			stale.Proofs = previousProofs
			control.post(t, stale, http.StatusBadRequest)
		}
		opened := control.post(t, open, http.StatusOK).requireGate(t, pair, true)
		read := control.post(t, retiredRouteControlRequest{Action: "read-open", Pair: pair}, http.StatusOK).requireGate(t, pair, true)
		if read != opened {
			t.Fatalf("read-open = %+v, want %+v", read, opened)
		}
		previousProofs = proofs
		return read
	}
	capture := func(source *routeledger.RetiredStore, binding routeledger.Scope, revision int64, snapshotID string, after time.Time) routeledger.RetiredSnapshot {
		t.Helper()
		if !after.IsZero() {
			mustExec(t, ledgerAdmin, "SELECT pg_catalog.pg_sleep_until($1)", after.Truncate(time.Millisecond).Add(time.Millisecond))
		}
		query := routeledger.RetiredQuery{Scope: binding, Generation: 1, Revision: revision, RemovedAtRevision: 2, TargetsDigest: digest}
		snapshot, err := source.CaptureRetired(ctx, query, snapshotID, controllerA)
		if err != nil {
			t.Fatal(err)
		}
		return snapshot
	}
	submit := func(key string, snapshot routeledger.RetiredSnapshot, revision, sequence int64, count int32) (*operation.Operation, error) {
		return controller.ReportStatus(barrierActor(ctx, controllerA, key),
			&ioriv1.ReportStatusRequest{EnvironmentId: fixtureEnvironment, Report: &ioriv1.StatusReport{
				AssignmentGeneration: 1, SpecRevision: revision, Sequence: sequence,
				ObservedAt: timestamppb.New(snapshot.MeasuredAt.Truncate(time.Millisecond)),
				Components: []*ioriv1.ComponentObservation{{ComponentId: "catalog", Kind: "web", State: "pending"}},
				RouteRetirements: []*ioriv1.RouteRetirementObservation{{
					Ref: &ioriv1.ExternalRef{Id: fixtureRouteA, Version: routeVersion}, RemovedAtRevision: 2,
					DestinationSnapshotId: snapshot.SnapshotID, InstalledFenceRevision: proto.Int64(revision),
					ActiveDestinationsForEnvironment: proto.Int32(count), UnattributedDestinationCount: proto.Int32(count),
				}},
			}})
	}
	requireReport := func(key string, snapshot routeledger.RetiredSnapshot, revision, sequence int64, count int32, result string) {
		t.Helper()
		op, err := submit(key, snapshot, revision, sequence, count)
		receipt := new(ioriv1.StatusReceipt)
		if err != nil || !op.GetDone() || op.GetResponse().UnmarshalTo(receipt) != nil || receipt.GetResult() != result ||
			receipt.GetSpecRevision() != revision || receipt.GetSequence() != sequence {
			t.Fatalf("ReportStatus(%s) = %v (%v), want %s", key, op, err, result)
		}
	}
	requireSettlement := func(revision, generation, sequence int64) {
		t.Helper()
		var got [3]int64
		err := admin.QueryRow(ctx, `SELECT COALESCE(settled_at_revision,0), COALESCE(settled_generation,0),
			COALESCE(settled_sequence,0) FROM iori.route_retirements
			WHERE environment_id = $1 AND route_id = $2 AND route_version = $3 AND removed_at_revision = 2`,
			fixtureEnvironment, fixtureRouteA, routeVersion).Scan(&got[0], &got[1], &got[2])
		if err != nil || got != [3]int64{revision, generation, sequence} {
			t.Fatalf("persisted retirement = %v (%v), want [%d %d %d]", got, err, revision, generation, sequence)
		}
	}

	save(fixtureRouteA, 8080, 1)
	request(http.MethodPost, assignPath, fmt.Sprintf(`{"controllerSubjectId":%q,"expectedGeneration":"0"}`, controllerA),
		"native-route-assignment").decode(t, new(operation.Operation))
	state := openRouteFence(getTarget(1))
	backend := routeledger.Backend{ClusterID: "cluster-a", NamespaceUID: "namespace-a", PodUID: "pod-a"}
	first := getTarget(1)
	notReady := poolObservation(first, backend, false)
	control.post(t, poolRequest("publish-pool", "native-not-ready", state, backend, notReady), http.StatusConflict)
	if _, err := ledger.Admit(ctx, scope, "before-verified-pool"); !errors.Is(err, routeledger.ErrNoBackend) {
		t.Fatalf("unready evidence changed the accepting pool: %v", err)
	}
	ready := poolObservation(first, backend, true)
	publish := poolRequest("publish-pool", "native-route-pool", state, backend, ready)
	if result := control.post(t, publish, http.StatusOK); result.EdgeVersion != state.EdgeVersion+1 {
		t.Fatalf("verified pool edge version = %d, want %d", result.EdgeVersion, state.EdgeVersion+1)
	}
	// The fixture supplies the network probe, while the production journal
	// admits, binds and completes the request through its scoped SQL roles.
	const probeReceipt = "native-active-probe"
	activeConfig.ControllerID = controllerA
	activeConfig.Probe = activeStatusProbeFixture(func(probeCtx context.Context, nonce string) (string, int, error) {
		started := time.Now().UTC().Truncate(time.Microsecond)
		claim, err := ledger.Admit(probeCtx, scope, probeReceipt)
		if err != nil {
			return "", 0, err
		}
		completed := time.Now().UTC().Truncate(time.Millisecond).Add(time.Millisecond)
		if _, err := ledgerAdmin.Exec(probeCtx, "SELECT pg_catalog.pg_sleep_until($1)", completed); err != nil {
			return "", 0, err
		}
		err = ledger.CompleteHTTP(probeCtx, scope, claim, routeledger.HTTPOutcome{
			StartedAt: started, CompletedAt: completed, Status: http.StatusOK,
			SandboxID: strings.Repeat("a", 64), ContainerID: strings.Repeat("b", 64),
			ProbeNonce: nonce, ProbePath: "/",
		})
		return probeReceipt, http.StatusOK, err
	})
	activeCollector, err := routeledger.OpenActive(ctx, activeReaderConfig,
		testPoolInDB(t, socket, activeCollectorRole, ledgerDB).Config(), auth, activeConfig)
	if err != nil {
		t.Fatalf("open scoped active route collector: %v", err)
	}
	t.Cleanup(activeCollector.Close)
	collectorHandler, err := effectreadback.NewActiveRouteOwner(effectreadback.ActiveRouteOwnerConfig{
		Scope: scope, ComponentID: componentID, Endpoint: endpoint, ReaderURI: reader,
		ControllerURI: activeCollectorPeer, ControllerID: controllerA,
	}, activeCollector)
	if err != nil {
		t.Fatal(err)
	}
	collectorServer, collectorRoots, collectorCert := serveD6MTLSOwner(t, activeRoutePeer, activeCollectorPeer, collectorHandler.ServeHTTP)
	captureClient, err := effectreadback.NewActiveRouteClient(scope, endpoint, ownerhttp.Config{
		Origin: collectorServer.URL, PeerURI: activeRoutePeer, RootCAs: collectorRoots, ClientCertificate: collectorCert, Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	const workloadSnapshotID = "native-status-workload-overlap"
	sampling := rolloutbridge.CoordinatedSampleRequest{Scope: scope, ComponentID: componentID, WorkloadTargetID: workload.TargetID,
		Sampling: rolloutsampler.Request{Fence: state.Fence, ProtectedTargets: targets, Replicas: 1}}
	sampler := &activeStatusSamplerFixture{
		request: sampling, instanceID: backend.PodUID, snapshotID: workloadSnapshotID,
		publish: func(at time.Time) { publishWorkload(first, backend, true, workloadSnapshotID, at) },
	}
	observation, err := rolloutbridge.ObserveRolloutStatus(ctx, sampler, captureClient, sampling)
	activeSnapshot := observation.Route
	activeRoute := activeSnapshot.Route
	if err != nil || activeRoute == nil || activeRoute.Probe == nil || len(activeRoute.Destinations) != 1 ||
		activeRoute.Probe.ID != probeReceipt || activeRoute.Probe.Backend != statusevidence.Backend(backend) ||
		!activeRoute.Destinations[0].Accepting || activeRoute.Destinations[0].Backend != statusevidence.Backend(backend) ||
		activeRoute.EdgeConfigVersion != fmt.Sprintf("edge-%d", state.EdgeVersion+1) ||
		!observation.ObservedAt.Equal(activeRoute.Probe.CompletedAt) || observation.ObservedAt.After(activeSnapshot.MeasuredAt) ||
		observation.Workload.SnapshotID != workloadSnapshotID {
		t.Fatalf("coordinate active HTTPS and workload observations = %+v (%v)", observation, err)
	}
	var savedProbe string
	err = ledgerAdmin.QueryRow(ctx, `SELECT probe_request_id FROM iori_route.active_snapshots WHERE snapshot_id = $1`,
		activeSnapshot.SnapshotID).Scan(&savedProbe)
	if err != nil || savedProbe != probeReceipt {
		t.Fatalf("active snapshot WAL probe request = %q (%v), want %q", savedProbe, err, probeReceipt)
	}
	observed := observation.ObservedAt
	outside := activeSnapshot.MeasuredAt.Truncate(time.Millisecond).Add(time.Millisecond)
	mustExec(t, ledgerAdmin, "SELECT pg_catalog.pg_sleep_until($1)", outside)
	publishWorkload(first, backend, true, "native-status-workload-outside", outside)
	_, report := statusSnapshot(t, first, 1, observed)
	claim := report.Components[0]
	claim.ReadyInstances[0].InstanceId = observation.Workload.Selection.InstanceIDs[0]
	claim.Route.Endpoint = activeRoute.Endpoint
	claim.Route.DestinationSnapshotId = activeSnapshot.SnapshotID
	claim.Route.ActiveDestinations[0].InstanceId = activeRoute.Destinations[0].Instance.InstanceID
	claim.Route.ProbeHttpStatus = proto.Int32(activeRoute.Probe.HTTPStatus)
	activeReport := func(key string, observation *ioriv1.StatusReport) (*operation.Operation, error) {
		return controller.ReportStatus(barrierActor(ctx, controllerA, key),
			&ioriv1.ReportStatusRequest{EnvironmentId: fixtureEnvironment, Report: observation})
	}
	invalid := proto.CloneOf(report)
	invalid.ObservedAt = timestamppb.New(outside)
	denied, err := activeReport("native-active-outside-interval", invalid)
	checkBarrierFailure(t, err, codes.InvalidArgument, "EVIDENCE_INVALID")
	var routeTimeRejected bool
	for _, detail := range status.Convert(err).Details() {
		if bad, ok := detail.(*errdetails.BadRequest); ok {
			for _, violation := range bad.GetFieldViolations() {
				routeTimeRejected = routeTimeRejected || (violation.GetField() == "/report/components/0/route" &&
					violation.GetDescription() == "report timestamp is later than the authoritative observation")
			}
		}
	}
	view := new(ioriv1.RevisionStatus)
	request(http.MethodGet, statusPath, "", "").decode(t, view)
	if !routeTimeRejected || denied != nil || view.GetState() == "ready" || view.GetLastObservation() != nil || view.GetLastVerified() != nil {
		t.Fatalf("report outside the route interval = %v (%v), status = %v", denied, err, view)
	}
	op, err := activeReport("native-active-ready", report)
	receipt := new(ioriv1.StatusReceipt)
	if err != nil || !op.GetDone() || op.GetResponse().UnmarshalTo(receipt) != nil || receipt.GetResult() != "accepted" ||
		receipt.GetSpecRevision() != 1 || receipt.GetSequence() != 1 {
		t.Fatalf("ReportStatus for the active route = %v (%v)", op, err)
	}
	view = new(ioriv1.RevisionStatus)
	request(http.MethodGet, statusPath, "", "").decode(t, view)
	statusComponents := view.GetLastObservation().GetComponents()
	if view.GetState() != "ready" || view.GetLastVerified().GetReportOperationId() != op.GetId() ||
		!view.GetLastObservation().GetObservedAt().AsTime().Equal(observed) || len(statusComponents) != 1 ||
		statusComponents[0].GetVerifiedEndpoint() != endpoint || statusComponents[0].GetMatchingReadyReplicas() != 1 {
		t.Fatalf("overlapping route and workload evidence did not verify the HTTPS endpoint: %v", view)
	}
	held, err := ledger.Admit(ctx, scope, "native-route-pending")
	if err != nil || held.Backend != backend {
		t.Fatalf("admit old route traffic: %+v (%v)", held, err)
	}

	save(fixtureRouteB, 8080, 2)
	second := getTarget(2)
	if items := second.GetRouteRetirements(); len(items) != 1 || items[0].GetRef().GetId() != fixtureRouteA ||
		items[0].GetRef().GetVersion() != routeVersion || items[0].GetRemovedAtRevision() != 2 {
		t.Fatalf("expected the exact A/v1 removal after ReplaceSpec: %v", items)
	}
	state = openRouteFence(second)
	withdrawn := control.post(t, retiredRouteControlRequest{
		Action: "withdraw", Pair: retiredRouteControlPair{Generation: state.Fence.Generation,
			Revision: state.Fence.Revision, TargetsDigest: state.Fence.TargetsDigest},
		RemovedAtRevision: 2, ExpectedEdgeVersion: state.EdgeVersion, CommandID: "native-route-withdraw",
	}, http.StatusOK)
	if withdrawn.EdgeVersion != state.EdgeVersion+1 {
		t.Fatalf("withdrawal edge version = %d, want %d", withdrawn.EdgeVersion, state.EdgeVersion+1)
	}
	pending := capture(observer, scope, 2, "native-retired-in-flight", time.Time{})
	if len(pending.Destinations) != 1 || pending.Destinations[0] != (routeledger.Destination{Backend: backend, InFlight: 1}) {
		t.Fatalf("withdrawal snapshot lost the live request: %+v", pending)
	}
	requireReport("native-status-in-flight", pending, 2, 2, 1, "accepted")
	requireSettlement(0, 0, 0)

	if err := ledger.Finish(ctx, scope, held); err != nil {
		t.Fatal(err)
	}
	historical := capture(observer, scope, 2, "native-retired-historical", pending.MeasuredAt)
	if len(historical.Destinations) != 0 {
		t.Fatalf("finished request stayed in the retirement snapshot: %+v", historical)
	}
	save(fixtureRouteB, 8081, 3)
	current := getTarget(3)
	state = openRouteFence(current)
	if _, err := ledger.Restore(ctx, scope, state.Fence, 2, state.EdgeVersion, "restore-while-absent", []routeledger.Backend{backend}); !errors.Is(err, routeledger.ErrStale) {
		t.Fatalf("a later Iori revision without the route restored admissions: %v", err)
	}
	requireReport("native-status-historical-zero", historical, 2, 3, 0, "accepted_history")
	requireSettlement(0, 0, 0)

	foreignScope := scope
	foreignScope.Address.EnvironmentID = secondEnvironment
	foreignObserver := openObserver(foreignScope, foreignReaderRole, foreignCollectorRole)
	foreignTarget := proto.CloneOf(current)
	foreignTarget.Target.Address.EnvironmentId = secondEnvironment
	foreignWriter, err := routeledger.OpenWithDeclarations(ctx, ledgerConfig, auth, foreignRetirementFixture{foreignScope})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(foreignWriter.Close)
	foreignFence := routeledger.Fence{Generation: 1, Revision: 3, TargetsDigest: digest, ControllerID: controllerA}
	if _, err := foreignWriter.CloseFence(ctx, foreignScope, foreignFence); err != nil {
		t.Fatal(err)
	}
	foreignPermit := signedRetiredRouteFixturePermit(t, fences, foreignTarget, foreignScope, foreignFence, targets)
	foreignState, err := foreignWriter.OpenFence(ctx, foreignScope, foreignFence, foreignPermit)
	if err != nil || !foreignState.Open {
		t.Fatalf("open foreign fixture fence: %+v (%v)", foreignState, err)
	}
	if _, err := foreignWriter.Withdraw(ctx, foreignScope, foreignState.Fence, 2, foreignState.EdgeVersion, "native-foreign-withdraw"); err != nil {
		t.Fatal(err)
	}
	foreign := capture(foreignObserver, foreignScope, 3, "native-retired-foreign", historical.MeasuredAt)
	lookups := []routeledger.RetiredLookup{{Query: foreign.Query, SnapshotID: foreign.SnapshotID}}
	if saved, err := foreignObserver.ReadRetired(ctx, lookups); err != nil || len(saved) != 1 || saved[0] == nil ||
		saved[0].Query != foreign.Query || !saved[0].MeasuredAt.Equal(foreign.MeasuredAt) {
		t.Fatalf("foreign owner could not read its own proof: %+v, %v", saved, err)
	}
	for _, rejected := range []routeledger.RetiredSnapshot{historical, foreign} {
		denied, err := submit("native-status-reject-"+rejected.SnapshotID, rejected, 3, 4, 0)
		checkBarrierFailure(t, err, codes.InvalidArgument, "EVIDENCE_INVALID")
		if denied != nil {
			t.Fatalf("rejected snapshot returned an operation: %v", denied)
		}
		requireSettlement(0, 0, 0)
	}

	final := capture(observer, scope, 3, "native-retired-current", foreign.MeasuredAt)
	requireReport("native-status-current-zero", final, 3, 4, 0, "accepted")
	requireSettlement(3, 1, 4)
	if remaining := getTarget(3).GetRouteRetirements(); len(remaining) != 0 {
		t.Fatalf("settled retirement remains in GetTarget: %v", remaining)
	}
	var observations, snapshots int
	err = admin.QueryRow(ctx, `SELECT count(*) FROM iori.status_route_observations
		WHERE environment_id = $1 AND route_id = $2 AND (
		    (sequence = 2 AND active_destination_count = 1 AND unattributed_destination_count = 1 AND applicable)
		    OR (sequence = 3 AND active_destination_count = 0 AND NOT applicable)
		    OR (sequence = 4 AND active_destination_count = 0 AND installed_fence_revision = 3 AND applicable)
		)`, fixtureEnvironment, fixtureRouteA).Scan(&observations)
	if err != nil || observations != 3 {
		t.Fatalf("persisted route observations = %d (%v), want three exact reports", observations, err)
	}
	err = ledgerAdmin.QueryRow(ctx, "SELECT count(*) FROM iori_route.retired_snapshots").Scan(&snapshots)
	if err != nil || snapshots != 4 {
		t.Fatalf("durable route owner snapshots = %d (%v), want four", snapshots, err)
	}
	save(fixtureRouteA, 8080, 4)
	current = getTarget(4)
	for _, retirement := range current.GetRouteRetirements() {
		if retirement.GetRef().GetId() == scope.RouteID && retirement.GetRef().GetVersion() == scope.RouteVersion {
			t.Fatalf("returned route unexpectedly carries an open retirement: %v", retirement)
		}
	}
	state = openRouteFence(current)
	if state.RemovedAtRevision != 2 {
		t.Fatalf("current gate did not expose the exact episode to a recovering controller: %+v", state)
	}
	restoredBackend := routeledger.Backend{ClusterID: backend.ClusterID, NamespaceUID: backend.NamespaceUID, PodUID: "pod-restored"}
	restore := poolRequest("restore-pool", "authorized-restore", state, restoredBackend, poolObservation(current, restoredBackend, true))
	restore.RemovedAtRevision = state.RemovedAtRevision
	if result := control.post(t, restore, http.StatusOK); result.EdgeVersion != state.EdgeVersion+1 {
		t.Fatalf("restored pool edge version = %d, want %d", result.EdgeVersion, state.EdgeVersion+1)
	}
	if claim, err := ledger.Admit(ctx, scope, "restored-route"); err != nil || claim.Fence != state.Fence || claim.Backend != restoredBackend {
		t.Fatalf("reintroduced route did not admit traffic: %+v, %v", claim, err)
	}
	active := control.post(t, retiredRouteControlRequest{Action: "read-open", Pair: restore.Pair}, http.StatusOK).requireGate(t, restore.Pair, true)
	if active.RemovedAtRevision != 0 {
		t.Fatalf("restored route still exposes a withdrawal episode: %+v", active)
	}
}

type activeStatusProbeFixture func(context.Context, string) (string, int, error)

func (f activeStatusProbeFixture) Probe(ctx context.Context, nonce string) (string, int, error) {
	return f(ctx, nonce)
}

type activeStatusSamplerFixture struct {
	request                rolloutbridge.CoordinatedSampleRequest
	instanceID, snapshotID string
	publish                func(time.Time)
	window                 rolloutsampler.Window
}

func (f *activeStatusSamplerFixture) BeginSample(_ context.Context, scope routeledger.Scope, target string,
	request rolloutsampler.Request) (rolloutsampler.Window, error) {
	if f.window.ID != "" || !f.matches(scope, target, request) {
		return rolloutsampler.Window{}, routeledger.ErrInvalid
	}
	start := time.Now().UTC().Truncate(time.Millisecond).Add(time.Millisecond)
	f.window = rolloutsampler.Window{ID: "native-workload-window", NotBefore: start, ExpiresAt: start.Add(rolloutsampler.WindowLifetime)}
	return f.window, nil
}

func (f *activeStatusSamplerFixture) FinishSample(_ context.Context, scope routeledger.Scope, target string,
	request rolloutsampler.Request, window rolloutsampler.Window, at time.Time) (rolloutsampler.Observation, error) {
	if window.ID == "" || window != f.window || !f.matches(scope, target, request) || at.Before(window.NotBefore) ||
		!at.Before(window.ExpiresAt) || at.After(time.Now()) || !at.Equal(at.Truncate(time.Millisecond)) {
		return rolloutsampler.Observation{}, routeledger.ErrInvalid
	}
	f.window = rolloutsampler.Window{}
	f.publish(at)
	return rolloutsampler.Observation{SnapshotID: f.snapshotID,
		Selection: routeledger.PoolSelection{ObservedAt: at, InstanceIDs: []string{f.instanceID}}}, nil
}

func (f *activeStatusSamplerFixture) matches(scope routeledger.Scope, target string, request rolloutsampler.Request) bool {
	return scope == f.request.Scope && target == f.request.WorkloadTargetID && request.Fence == f.request.Sampling.Fence &&
		request.Replicas == f.request.Sampling.Replicas && slices.Equal(request.ProtectedTargets, f.request.Sampling.ProtectedTargets)
}

const retiredRouteControlTime = "2006-01-02T15:04:05.000000000Z"

type retiredRouteControlPair struct {
	Generation    int64  `json:"assignmentGeneration,string"`
	Revision      int64  `json:"specRevision,string"`
	TargetsDigest string `json:"protectedTargetsDigest"`
}

type retiredRouteControlProof struct {
	Target      store.FenceTarget `json:"target"`
	Mechanism   string            `json:"mechanism"`
	EvidenceRef string            `json:"evidenceRef"`
	Attestation string            `json:"attestation"`
}

type retiredRouteControlRequest struct {
	Version             int                        `json:"version"`
	Action              string                     `json:"action"`
	Pair                retiredRouteControlPair    `json:"pair"`
	ObservedAt          string                     `json:"observedAt,omitempty"`
	InstanceIDs         []string                   `json:"instanceIds,omitempty"`
	Proofs              []retiredRouteControlProof `json:"proofs,omitempty"`
	RemovedAtRevision   int64                      `json:"removedAtRevision,string,omitempty"`
	ExpectedEdgeVersion int64                      `json:"expectedEdgeVersion,string,omitempty"`
	CommandID           string                     `json:"commandId,omitempty"`
}

type retiredRouteControlResponse struct {
	Version int    `json:"version"`
	Action  string `json:"action"`
	Gate    *struct {
		Pair              retiredRouteControlPair `json:"pair"`
		Open              bool                    `json:"open"`
		EdgeVersion       int64                   `json:"edgeVersion,string"`
		RemovedAtRevision int64                   `json:"removedAtRevision,string"`
	} `json:"gate"`
	Measurement *struct {
		ClosedAt    string `json:"closedAt"`
		EvidenceRef string `json:"evidenceRef"`
	} `json:"measurement"`
	Proof       *retiredRouteControlProof `json:"proof"`
	EdgeVersion int64                     `json:"edgeVersion,string"`
}

func (r retiredRouteControlResponse) requireGate(t *testing.T, pair retiredRouteControlPair, open bool) routeledger.FenceState {
	t.Helper()
	if r.Gate == nil || r.Gate.Pair != pair || r.Gate.Open != open || r.Gate.EdgeVersion < 1 {
		t.Fatalf("%s gate = %+v, want pair %+v open=%t", r.Action, r.Gate, pair, open)
	}
	return routeledger.FenceState{
		Fence: routeledger.Fence{Generation: pair.Generation, Revision: pair.Revision, TargetsDigest: pair.TargetsDigest, ControllerID: controllerA},
		Open:  open, EdgeVersion: r.Gate.EdgeVersion, RemovedAtRevision: r.Gate.RemovedAtRevision,
	}
}

type retiredRouteControl struct {
	origin string
	client *http.Client
}

func serveRetiredRouteControl(t *testing.T, scope routeledger.Scope, owner *routeledger.FenceOwner) retiredRouteControl {
	t.Helper()
	const peerURI = "spiffe://fixture.iori/owners/route-effect"
	handler, err := routeeffectapi.New(routeeffectapi.Config{Scope: scope, ControllerID: controllerA, PeerURI: peerA}, owner)
	if err != nil {
		t.Fatal(err)
	}
	server, roots, cert := serveD6MTLSOwner(t, peerURI, peerA, handler.ServeHTTP)
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS12, RootCAs: roots, Certificates: []tls.Certificate{cert},
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 || !ownerhttp.MatchesPeerURI(state.PeerCertificates[0], peerURI) {
				return errors.New("unexpected route effect owner identity")
			}
			return nil
		},
	}}}
	t.Cleanup(client.CloseIdleConnections)
	return retiredRouteControl{origin: server.URL, client: client}
}

func (c retiredRouteControl) post(t *testing.T, request retiredRouteControlRequest, wantStatus int) retiredRouteControlResponse {
	t.Helper()
	request.Version = 1
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	result := callHTTP(t.Context(), c.client, c.origin, http.MethodPost, routeeffectapi.Path, string(body), "", "")
	if result.err != nil || result.status != wantStatus {
		t.Fatalf("%s at revision %d returned %d %s (%v), want %d",
			request.Action, request.Pair.Revision, result.status, result.body, result.err, wantStatus)
	}
	var response retiredRouteControlResponse
	if wantStatus == http.StatusOK {
		if err := json.Unmarshal(result.body, &response); err != nil || response.Version != 1 || response.Action != request.Action {
			t.Fatalf("invalid %s response: %s (%v)", request.Action, result.body, err)
		}
	}
	return response
}

type retiredRouteTargetReader struct {
	client ioriv1.InternalControllerServiceClient
}

func (retiredRouteTargetReader) BoundController() (string, string) {
	return controllerA, fixtureAccount
}

func (r retiredRouteTargetReader) GetTarget(ctx context.Context, environment string) (*ioriv1.ControllerTarget, error) {
	return r.client.GetTarget(barrierActor(ctx, controllerA, ""), &ioriv1.GetTargetRequest{EnvironmentId: environment})
}

type foreignRetirementFixture struct{ scope routeledger.Scope }

func (f foreignRetirementFixture) AuthorizeRoute(_ context.Context, intent routeledger.DeclarationIntent) error {
	if intent.Scope == f.scope && intent.Action == routeledger.RetireRoute && intent.RemovedAtRevision == 2 {
		return nil
	}
	return routeledger.ErrStale
}

func signedRetiredRouteFixturePermit(
	t *testing.T, fixture barrierFixture, target *ioriv1.ControllerTarget,
	scope routeledger.Scope, fence routeledger.Fence, targets []store.FenceTarget,
) routeledger.OpeningPermit {
	t.Helper()
	request := fixture.report(t, target, fence.Revision, time.Minute)
	barrier := request.GetBarrier()
	proofs := make([]fenceproof.Proof, len(barrier.GetProofs()))
	for i, proof := range barrier.GetProofs() {
		proofs[i] = fenceproof.Proof{
			Target:    store.FenceTarget{Kind: proof.GetTarget().GetKind(), TargetID: proof.GetTarget().GetTargetId()},
			Mechanism: proof.GetMechanism(), EvidenceRef: proof.GetEvidenceRef(), Attestation: proof.GetAttestation(),
		}
	}
	observed := barrier.GetObservedAt().AsTime()
	verified, err := fixture.verifier.VerifyBarrier(time.Now(), fenceproof.Barrier{
		Address: fenceproof.Address(scope.Address), Generation: fence.Generation, Revision: fence.Revision,
		TargetsDigest: fence.TargetsDigest, RequestedAt: observed, ObservedAt: observed, Targets: targets,
	}, proofs)
	if err != nil || len(verified) == 0 {
		t.Fatalf("verify fixture barrier for the local ledger: %v", err)
	}
	expires := verified[0].ExpiresAt
	for _, proof := range verified[1:] {
		if proof.ExpiresAt.Before(expires) {
			expires = proof.ExpiresAt
		}
	}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	return routeledger.OpeningPermit{Scope: scope, Fence: fence, ExpiresAt: expires,
		BarrierDigest: fmt.Sprintf("sha256:%x", sha256.Sum256(body))}
}

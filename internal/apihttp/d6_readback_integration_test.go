// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/gowebpki/jcs"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadreadback"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type d6Placement struct {
	scope     statusevidence.Scope
	target    store.FenceTarget
	component string
	instance  string
	observed  time.Time
}

const d6WireTime = "2006-01-02T15:04:05.000000000Z"

const (
	d6Confirmed int32 = iota
	d6WrongScope
	d6OldMeasurement
	d6Missing
)

const (
	d6PlacementConfirmed int32 = iota
	d6PlacementWrongScope
	d6PlacementWrongSelector
)

type d6ReadItem struct {
	ItemID   string `json:"itemId"`
	Kind     string `json:"kind"`
	Selector struct {
		ComponentID string   `json:"componentId"`
		InstanceIDs []string `json:"instanceIds"`
		ObservedAt  string   `json:"observedAt"`
	} `json:"selector"`
}

func (p *d6Placement) matches(scope map[string]any, item d6ReadItem) bool {
	if p == nil {
		return false
	}
	address, _ := scope["address"].(map[string]any)
	return item.ItemID != "" && item.Kind == statusevidence.KindInstances && item.Selector.ComponentID == p.component &&
		slices.Equal(item.Selector.InstanceIDs, []string{p.instance}) && item.Selector.ObservedAt == p.observed.Format(d6WireTime) &&
		scope["installationId"] == fenceAudience && scope["assignmentGeneration"] == strconv.FormatInt(p.scope.AssignmentGeneration, 10) &&
		scope["specRevision"] == strconv.FormatInt(p.scope.SpecRevision, 10) && scope["protectedTargetsDigest"] == p.scope.ProtectedTargetsDigest &&
		address["accountId"] == p.scope.Address.AccountID && address["projectId"] == p.scope.Address.ProjectID &&
		address["applicationId"] == p.scope.Address.ApplicationID && address["environmentId"] == p.scope.Address.EnvironmentID
}

type d6WorkloadProfile struct {
	plan atomic.Pointer[effectreadback.WorkloadPlan]
}

func (p *d6WorkloadProfile) ReadWorkloadProfile(_ context.Context, query effectreadback.WorkloadProfileQuery) (*effectreadback.WorkloadPlan, error) {
	plan := p.plan.Load()
	if plan == nil || query.InstallationID != fenceAudience || query.Scope != plan.Scope || query.Target != plan.Target ||
		query.ComponentID != plan.ComponentID || query.ProfileID != plan.ProfileID {
		return nil, nil
	}
	return plan, nil
}

func TestD6OwnerReadBack(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	ctx := t.Context()
	cluster := testPool(t, socket, "iori_dl01_admin")
	var isolated bool
	if err := cluster.QueryRow(ctx, `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL fixture required: %v", err)
	}
	const database, runtime = "iori_d6_readback_test", "iori_d6_readback_runtime"
	mustExec(t, cluster, `CREATE DATABASE iori_d6_readback_test`)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(cleanup, `DROP DATABASE iori_d6_readback_test`); err != nil {
			t.Errorf("drop D6 fixture database: %v", err)
		}
		if _, err := cluster.Exec(cleanup, `DROP ROLE IF EXISTS iori_d6_readback_runtime`); err != nil {
			t.Errorf("drop D6 fixture role: %v", err)
		}
	})
	admin := testPoolInDB(t, socket, "iori_dl01_admin", database)
	if err := store.Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	mustExec(t, cluster, `CREATE ROLE iori_d6_readback_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION`)
	mustExec(t, cluster, `GRANT iori_runtime TO iori_d6_readback_runtime`)
	mustExec(t, admin, `INSERT INTO iori.applications (account_id, project_id, application_id, name, confirmed)
		VALUES ($1,$2,$3,'status',true)`, fixtureAccount, fixtureProject, fixtureApplication)
	mustExec(t, admin, `INSERT INTO iori.environments (account_id, project_id, application_id, environment_id, name, confirmed)
		VALUES ($1,$2,$3,$4,'staging',true)`, fixtureAccount, fixtureProject, fixtureApplication, fixtureEnvironment)

	targetBinding := store.FenceTarget{Kind: "workloads", TargetID: "fixture-owner-a"}
	var expectedPlacement atomic.Pointer[d6Placement]
	var placementMode atomic.Int32
	var placementCalls atomic.Int64
	const placementPeer = "spiffe://fixture.iori/owners/placement"
	placementServer, placementRoots, placementCert := serveD6MTLSOwner(t, placementPeer, "spiffe://fixture.iori/services/iori-placement",
		func(w http.ResponseWriter, req *http.Request) {
			placementCalls.Add(1)
			serveD6Placement(t, w, req, expectedPlacement.Load(), placementMode.Load())
		})
	resolver, err := effectreadback.NewPlacement(fenceAudience, ownerhttp.Config{
		Origin: placementServer.URL, PeerURI: placementPeer, RootCAs: placementRoots, ClientCertificate: placementCert, Timeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	var snapshot atomic.Pointer[statusOwnerSnapshot]
	var ownerMode atomic.Int32
	var ownerCalls atomic.Int64
	snapshots := d6SnapshotDatabase(t, socket)
	profileReader := new(d6WorkloadProfile)
	observerConfig := effectreadback.WorkloadOwnerConfig{
		InstallationID: fenceAudience, Timeout: time.Second,
		Scopes:   []effectreadback.WorkloadOwnerScope{{AccountID: fixtureAccount, ProjectID: fixtureProject, TargetIDs: []string{targetBinding.TargetID}}},
		Profiles: map[string]effectreadback.WorkloadProfileReader{targetBinding.TargetID: profileReader},
	}
	const readerURI = "spiffe://fixture.iori/services/iori-readback"
	const publisherURI = "spiffe://fixture.iori/owners/native-publisher"
	observerConfig.CallerURI = readerURI
	standardReadback, err := effectreadback.NewWorkloadOwner(observerConfig, snapshots)
	if err != nil {
		t.Fatal(err)
	}
	observerConfig.CallerURI = publisherURI
	standardPublisher, err := effectreadback.NewWorkloadSnapshotPublisher(observerConfig, snapshots)
	if err != nil {
		t.Fatal(err)
	}
	const publisherPeer = "spiffe://fixture.iori/owners/workload-snapshots"
	publisherServer, publisherRoots, publisherCert := serveD6MTLSOwner(t, publisherPeer, publisherURI,
		standardPublisher.ServeHTTP)
	publicationClient, err := effectreadback.NewWorkloadPublishClient(effectreadback.WorkloadPublishClientConfig{
		InstallationID: fenceAudience, Origin: publisherServer.URL, PeerURI: publisherPeer,
		RootCAs: publisherRoots, ClientCertificate: publisherCert, Timeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	const ownerPeer = "spiffe://fixture.iori/owners/workloads"
	owner, ownerRoots, ownerCert := serveD6MTLSOwner(t, ownerPeer, readerURI,
		func(w http.ResponseWriter, req *http.Request) {
			ownerCalls.Add(1)
			mode := ownerMode.Load()
			if mode == d6Confirmed {
				standardReadback.ServeHTTP(w, req)
				return
			}
			serveD6Workload(w, req, expectedPlacement.Load(), snapshot.Load(), mode)
		})
	ownerConfig := effectreadback.OwnerConfig{
		ID: "workload-owner", Origin: owner.URL, PeerURI: ownerPeer, RootCAs: ownerRoots, ClientCertificate: ownerCert,
	}
	authority, err := effectreadback.New(effectreadback.Config{
		InstallationID: fenceAudience, Owners: []effectreadback.OwnerConfig{ownerConfig},
		Targets: []effectreadback.TargetBinding{{Target: targetBinding, OwnerID: ownerConfig.ID}},
	}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	auth := &assignmentAuthorities{testAuthorities: new(testAuthorities)}
	repo, err := store.New(testPoolInDB(t, socket, runtime, database), auth)
	if err != nil {
		t.Fatal(err)
	}
	fences := newBarrierFixture(t)
	svc := assignmentService(t, repo, auth, fences, service.SpecRules{CurrentVersion: spec.Version2, Normalize: spec.NormalizeV1})
	svc, err = svc.WithStatusReports(repo, authority)
	if err != nil {
		t.Fatal(err)
	}
	public := serveAssignmentHTTPS(t, svc, auth)
	request := func(method, path, body, key string) httpResult {
		return callHTTP(ctx, public.Client(), public.URL, method, path, body, key, fixtureToken)
	}
	env := new(ioriv1.EnvironmentView)
	request(http.MethodGet, environmentPath, "", "").decode(t, env)
	specOp := new(operation.Operation)
	request(http.MethodPost, environmentPath+":replaceSpec", replaceBody(webSpec(8080), env.GetWritePrecondition()), "d6-save-environment-spec").decode(t, specOp)
	assertReceipt(t, specOp, "saved", 1)
	request(http.MethodPost, assignPath, fmt.Sprintf(`{"controllerSubjectId":%q,"expectedGeneration":"0"}`, controllerA),
		"d6-assign-controller").decode(t, new(operation.Operation))

	private, _ := serveAssignmentControllers(t, svc, auth)
	controller := ioriv1.NewInternalControllerServiceClient(private)
	getTarget := func() *ioriv1.ControllerTarget {
		t.Helper()
		target, err := controller.GetTarget(barrierActor(ctx, controllerA, ""), &ioriv1.GetTargetRequest{EnvironmentId: fixtureEnvironment})
		if err != nil {
			t.Fatal(err)
		}
		return target
	}
	target := getTarget()
	barrier, err := controller.ReportAssignmentBarrier(barrierActor(ctx, controllerA, "d6-activate-controller"),
		fences.report(t, target, target.GetCurrent().GetRevision(), time.Minute))
	checkBarrierReceipt(t, barrier, err, 1)

	target = getTarget()
	observed := time.Now().UTC().Truncate(time.Millisecond)
	facts, report := statusSnapshot(t, target, 1, observed)
	report.Components[0].Route = nil
	expectedPlacement.Store(&d6Placement{scope: facts.scope, target: targetBinding,
		component: report.Components[0].GetComponentId(), instance: facts.instance.InstanceID, observed: observed})
	snapshot.Store(facts)

	const key = "d6-report-workload"
	submit := func() (*operation.Operation, error) {
		return controller.ReportStatus(barrierActor(ctx, controllerA, key), &ioriv1.ReportStatusRequest{
			EnvironmentId: fixtureEnvironment, Report: report,
		})
	}
	assertStatus := func(state, result string) *ioriv1.RevisionStatus {
		t.Helper()
		view := new(ioriv1.RevisionStatus)
		request(http.MethodGet, statusPath, "", "").decode(t, view)
		if view.GetState() != state || view.GetResult() != result {
			t.Fatalf("status = %v, want %s/%s", view, state, result)
		}
		return view
	}
	assertStored := func(expected int) {
		t.Helper()
		var observations, receipts int
		err := admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM iori.status_observations),
			(SELECT count(*) FROM iori.operation_receipts WHERE rpc = $1)`, store.ReportStatusRPC).Scan(&observations, &receipts)
		if err != nil || observations != expected || receipts != expected {
			t.Fatalf("persisted observations/receipts = %d/%d, want %d/%d (%v)", observations, receipts, expected, expected, err)
		}
	}
	for _, negative := range []struct {
		name           string
		placementMode  int32
		ownerMode      int32
		code           codes.Code
		reason         string
		wantOwnerCalls int64
	}{
		{"placement echoes a different scope", d6PlacementWrongScope, d6Confirmed, codes.Unavailable, "DEPENDENCY_UNAVAILABLE", 0},
		{"placement echoes a different selector digest", d6PlacementWrongSelector, d6Confirmed, codes.Unavailable, "DEPENDENCY_UNAVAILABLE", 0},
		{"wrong echoed scope", d6PlacementConfirmed, d6WrongScope, codes.Unavailable, "DEPENDENCY_UNAVAILABLE", 1},
		{"owner measured before reported time", d6PlacementConfirmed, d6OldMeasurement, codes.InvalidArgument, "EVIDENCE_INVALID", 1},
		{"owner reports missing or mismatch", d6PlacementConfirmed, d6Missing, codes.InvalidArgument, "EVIDENCE_INVALID", 1},
	} {
		t.Run(negative.name, func(t *testing.T) {
			placementMode.Store(negative.placementMode)
			ownerMode.Store(negative.ownerMode)
			beforePlacement, beforeOwner := placementCalls.Load(), ownerCalls.Load()
			_, err := submit()
			checkBarrierFailure(t, err, negative.code, negative.reason)
			if placements, reads := placementCalls.Load()-beforePlacement, ownerCalls.Load()-beforeOwner; placements != 1 || reads != negative.wantOwnerCalls {
				t.Fatalf("rejected report called placement %d times and owner %d times, want 1/%d", placements, reads, negative.wantOwnerCalls)
			}
			assertStored(0)
			view := assertStatus("waiting_first_report", "wait")
			if view.GetLastObservation() != nil || view.GetLastVerified() != nil {
				t.Fatalf("rejected readback surfaced in revision status: %v", view)
			}
		})
	}
	placementMode.Store(d6PlacementConfirmed)
	ownerMode.Store(d6Confirmed)
	_, err = submit()
	checkBarrierFailure(t, err, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
	assertStored(0)
	assertStatus("waiting_first_report", "wait")
	publishD6Snapshot(t, publicationClient, expectedPlacement.Load(), facts)
	publishD6Snapshot(t, publicationClient, expectedPlacement.Load(), facts)
	_, err = submit()
	checkBarrierFailure(t, err, codes.InvalidArgument, "EVIDENCE_INVALID")
	assertStored(0)
	assertStatus("waiting_first_report", "wait")
	instance := facts.instance
	profileReader.plan.Store(&effectreadback.WorkloadPlan{
		Scope: facts.scope, Target: targetBinding, ComponentID: expectedPlacement.Load().component, ProfileID: "d6-profile",
		ClusterID: instance.Backend.ClusterID, NamespaceUID: instance.Backend.NamespaceUID, ServiceAccountUID: "service-account-1",
		VaultAuthMount: "auth/kubernetes", VaultRole: "d6-vault-profile", VaultAudience: "vault:d6-profile",
		ACLDigest: instance.AppliedFingerprint, LaunchPlanDigest: instance.AppliedFingerprint, ProfileDigest: instance.AppliedFingerprint,
	})
	beforePlacement, beforeOwner := placementCalls.Load(), ownerCalls.Load()
	accepted, err := submit()
	receipt := new(ioriv1.StatusReceipt)
	if err != nil || !accepted.GetDone() || accepted.GetResponse().UnmarshalTo(receipt) != nil ||
		receipt.GetResult() != "accepted" || receipt.GetAssignmentGeneration() != 1 || receipt.GetSpecRevision() != 1 || receipt.GetSequence() != 1 {
		t.Fatalf("valid owner readback receipt = %v (%v)", accepted, err)
	}
	assertStored(1)
	ready := assertStatus("ready", "ready")
	if ready.GetLastVerified().GetReportOperationId() != accepted.GetId() || ready.GetLastObservation() == nil {
		t.Fatalf("ready projection missing accepted observation: %v", ready)
	}
	if placementCalls.Load() != beforePlacement+1 || ownerCalls.Load() != beforeOwner+2 {
		t.Fatal("accepted report did not read placement, snapshot and workload profile once each")
	}
	owner.Close()
	placementServer.Close()
	replayed, err := submit()
	if err != nil || !proto.Equal(accepted, replayed) || placementCalls.Load() != beforePlacement+1 || ownerCalls.Load() != beforeOwner+2 {
		t.Fatalf("offline replay = %v (%v), placement calls = %d, owner calls = %d", replayed, err, placementCalls.Load(), ownerCalls.Load())
	}
	assertStored(1)
	assertStatus("ready", "ready")
}

func d6SnapshotDatabase(t *testing.T, socket string) *workloadreadback.PostgresStore {
	t.Helper()
	cluster := testPool(t, socket, "iori_dl01_admin")
	const provisionGroup = `DO $group$ BEGIN
		PERFORM pg_advisory_xact_lock(20261204090000);
		IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'iori_workload_readback_runtime') THEN
			CREATE ROLE iori_workload_readback_runtime NOLOGIN;
		END IF;
	END $group$`
	mustExec(t, cluster, provisionGroup)
	mustExec(t, cluster, `CREATE DATABASE iori_d6_observer_store_test`)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, cleanup := range []string{`DROP DATABASE iori_d6_observer_store_test`, `DROP ROLE IF EXISTS iori_d6_snapshot_fixture_runtime`} {
			if _, err := cluster.Exec(ctx, cleanup); err != nil {
				t.Errorf("cleanup workload snapshot fixture: %v", err)
			}
		}
	})
	mustExec(t, cluster, `CREATE ROLE iori_d6_snapshot_fixture_runtime LOGIN IN ROLE iori_workload_readback_runtime`)
	admin := testPoolInDB(t, socket, "iori_dl01_admin", "iori_d6_observer_store_test")
	schema, err := os.ReadFile("../../deploy/postgresql/20261204090000_workload_readback.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(t.Context(), string(schema), pgx.QueryExecModeSimpleProtocol); err != nil {
		t.Fatal(err)
	}
	mustExec(t, admin, "GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_workload_readback_runtime")
	config := testPoolInDB(t, socket, "iori_d6_snapshot_fixture_runtime", "iori_d6_observer_store_test").Config()
	store, err := workloadreadback.OpenPostgresStore(t.Context(), config, &testAuthorities{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	return store
}

func publishD6Snapshot(t *testing.T, client *effectreadback.WorkloadPublishClient, placement *d6Placement, facts *statusOwnerSnapshot) {
	t.Helper()
	instance := facts.instance
	instance.ProfileID = "d6-profile"
	instance.WorkloadUID = "deployment-1"
	instance.LaunchPlanDigest = instance.AppliedFingerprint
	snapshot, err := effectreadback.NewNativeWorkloadSnapshot(effectreadback.NativeWorkloadSnapshotInput{
		WorkloadSelection: effectreadback.WorkloadSelection{
			InstallationID: fenceAudience, Scope: placement.scope, TargetID: placement.target.TargetID,
			ComponentID: placement.component, InstanceIDs: []string{instance.InstanceID},
		},
		SnapshotID: "d6-workload-snapshot", MeasuredAt: facts.observed, ValidFrom: facts.observed,
		ValidThrough: facts.observed, ClusterID: instance.Backend.ClusterID, NamespaceUID: instance.Backend.NamespaceUID, ResourceVersion: "list-version",
		Instances: []effectreadback.NativeWorkloadInstance{{Instance: instance, PodResourceVersion: "pod-version", NodeUID: "node-1",
			ContainerID: "containerd://container-1", RuntimeStateVersion: "runtime-version"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.PublishWorkloadSnapshot(t.Context(), snapshot); err != nil {
		t.Fatalf("workload snapshot publication: %v", err)
	}
}

func serveD6Placement(t *testing.T, w http.ResponseWriter, req *http.Request, placement *d6Placement, mode int32) {
	var packet struct {
		Version   int            `json:"version"`
		RequestID string         `json:"requestId"`
		Scope     map[string]any `json:"scope"`
		Items     []struct {
			d6ReadItem
			SelectorDigest string `json:"selectorDigest"`
		} `json:"items"`
	}
	invalid := func(message string) {
		t.Error(message)
		http.Error(w, message, http.StatusBadRequest)
	}
	decoder := json.NewDecoder(req.Body)
	decoder.DisallowUnknownFields()
	if req.Method != http.MethodPost || req.URL.Path != "/v1/resolve-read-targets" || req.URL.RawQuery != "" ||
		req.Header.Get("Authorization") != "" || req.Header.Get("Cache-Control") != "no-store" || decoder.Decode(&packet) != nil ||
		packet.Version != 1 || packet.RequestID == "" || len(packet.Items) != 1 {
		invalid("unexpected placement request")
		return
	}
	item := packet.Items[0]
	if !placement.matches(packet.Scope, item.d6ReadItem) {
		invalid("unexpected placement scope or selector")
		return
	}
	selector, err := json.Marshal(item.d6ReadItem)
	if err != nil {
		invalid("could not encode placement selector")
		return
	}
	canonical, err := jcs.Transform(selector)
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256(canonical))
	if err != nil || item.SelectorDigest != digest {
		invalid("unexpected placement selector digest")
		return
	}
	switch mode {
	case d6PlacementWrongScope:
		packet.Scope["assignmentGeneration"] = strconv.FormatInt(placement.scope.AssignmentGeneration+1, 10)
	case d6PlacementWrongSelector:
		digest = fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("different selector")))
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"version": packet.Version, "requestId": packet.RequestID, "scope": packet.Scope,
		"results": []map[string]any{{"itemId": item.ItemID, "selectorDigest": digest, "target": placement.target}},
	})
}

func serveD6Workload(w http.ResponseWriter, req *http.Request, placement *d6Placement, facts *statusOwnerSnapshot, mode int32) {
	var packet struct {
		Version   int            `json:"version"`
		RequestID string         `json:"requestId"`
		Scope     map[string]any `json:"scope"`
		Items     []struct {
			d6ReadItem
			Target store.FenceTarget `json:"target"`
		} `json:"items"`
	}
	if facts == nil || req.Method != http.MethodPost || req.URL.Path != "/v1/readback" ||
		req.Header.Get("Authorization") != "" || json.NewDecoder(req.Body).Decode(&packet) != nil ||
		packet.Version != 1 || packet.RequestID == "" || len(packet.Items) != 1 {
		http.Error(w, "unexpected owner request", http.StatusBadRequest)
		return
	}
	item := packet.Items[0]
	if !placement.matches(packet.Scope, item.d6ReadItem) || item.Target != placement.target {
		http.Error(w, "unexpected owner scope or selector", http.StatusBadRequest)
		return
	}

	instance := facts.instance
	measured := facts.observed
	if mode == d6WrongScope {
		address := packet.Scope["address"].(map[string]any)
		address["environmentId"] = secondEnvironment
	}
	if mode == d6OldMeasurement {
		measured = measured.Add(-time.Millisecond)
	}
	result := map[string]any{"itemId": item.ItemID, "target": item.Target, "kind": item.Kind, "result": statusevidence.Confirmed}
	if mode == d6Missing {
		result["result"] = statusevidence.MissingOrMismatch
	} else {
		result["value"] = map[string]any{
			"snapshotId": "d6-workload-snapshot", "measuredAt": measured.Format(d6WireTime), "readAt": measured.Format(d6WireTime),
			"validFrom": measured.Add(-time.Second).Format(d6WireTime), "validThrough": measured.Format(d6WireTime),
			"data": d6InstancesPayload(instance),
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"version": packet.Version, "requestId": packet.RequestID, "scope": packet.Scope, "results": []any{result},
	})
}

func d6InstancesPayload(instance statusevidence.Instance) map[string]any {
	return map[string]any{
		"clusterId": instance.Backend.ClusterID, "namespaceUid": instance.Backend.NamespaceUID, "resourceVersion": "list-version",
		"instances": []map[string]any{{
			"instanceId": instance.InstanceID, "podUid": instance.Backend.PodUID, "podResourceVersion": "pod-version",
			"workloadUid": "deployment-1", "nodeUid": "node-1", "containerId": "containerd://container-1",
			"runtimeStateVersion": "runtime-version", "generation": strconv.FormatInt(instance.Generation, 10),
			"revision": strconv.FormatInt(instance.Revision, 10), "ready": true,
			"imageDigest": instance.ImageDigest, "runtimeImageDigest": instance.RuntimeImageDigest,
			"platform":           map[string]string{"os": "linux", "architecture": "amd64", "variant": ""},
			"appliedFingerprint": instance.AppliedFingerprint, "launchPlanDigest": instance.AppliedFingerprint,
			"bindings": []any{},
		}},
	}
}

func serveD6MTLSOwner(t *testing.T, ownerURI, readerURI string, handler http.HandlerFunc) (*httptest.Server, *x509.CertPool, tls.Certificate) {
	t.Helper()
	ownerID, err := url.Parse(ownerURI)
	if err != nil {
		t.Fatal(err)
	}
	ca := assignmentCertificate(t, 1, nil, "")
	client := assignmentCertificate(t, 2, &ca, readerURI)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	t.Cleanup(server.Close)
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(3), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		URIs: []*url.URL{ownerID}, IPAddresses: []net.IP{server.Listener.Addr().(*net.TCPAddr).IP},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.Leaf, public, ca.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.Leaf)
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: private}},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) != 1 ||
				len(state.PeerCertificates[0].URIs) != 1 || state.PeerCertificates[0].URIs[0].String() != readerURI {
				return errors.New("unexpected Iori readback credential")
			}
			return nil
		},
	}
	server.StartTLS()
	return server, roots, client
}

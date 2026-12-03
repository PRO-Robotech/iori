// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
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
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type d6Placement struct {
	scope     statusevidence.Scope
	target    store.FenceTarget
	component string
	instance  string
	observed  time.Time
}

const (
	d6Confirmed int32 = iota
	d6WrongScope
	d6OldMeasurement
	d6Missing
)

type d6Resolver struct {
	placement atomic.Pointer[d6Placement]
	calls     atomic.Int64
}

func (r *d6Resolver) ResolveReadTargets(_ context.Context, req statusevidence.ReadRequest) ([]effectreadback.TargetSelection, error) {
	r.calls.Add(1)
	p := r.placement.Load()
	if p == nil || req.Scope != p.scope || !slices.Equal(req.ProtectedTargets, []store.FenceTarget{p.target}) || len(req.Items) != 1 {
		return nil, errors.New("unexpected readback scope")
	}
	item := req.Items[0]
	if item.Kind != statusevidence.KindInstances || item.ComponentID != p.component ||
		!slices.Equal(item.InstanceIDs, []string{p.instance}) || !item.ObservedAt.Equal(p.observed) {
		return nil, errors.New("unexpected workload selector")
	}
	return []effectreadback.TargetSelection{{ItemID: item.ID, Target: p.target}}, nil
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
	resolver := new(d6Resolver)
	var snapshot atomic.Pointer[statusOwnerSnapshot]
	var responseMode atomic.Int32
	var calls atomic.Int64
	owner, ownerConfig := d6ReadbackOwner(t, func(w http.ResponseWriter, req *http.Request) {
		calls.Add(1)
		serveD6Workload(w, req, resolver.placement.Load(), snapshot.Load(), responseMode.Load())
	})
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
	resolver.placement.Store(&d6Placement{scope: facts.scope, target: targetBinding,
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
		name   string
		mode   int32
		code   codes.Code
		reason string
	}{
		{"wrong echoed scope", d6WrongScope, codes.Unavailable, "DEPENDENCY_UNAVAILABLE"},
		{"owner measured before reported time", d6OldMeasurement, codes.InvalidArgument, "EVIDENCE_INVALID"},
		{"owner reports missing or mismatch", d6Missing, codes.InvalidArgument, "EVIDENCE_INVALID"},
	} {
		t.Run(negative.name, func(t *testing.T) {
			responseMode.Store(negative.mode)
			before := calls.Load()
			_, err := submit()
			checkBarrierFailure(t, err, negative.code, negative.reason)
			if calls.Load() != before+1 {
				t.Fatal("rejected report did not execute exactly one owner read")
			}
			assertStored(0)
			view := assertStatus("waiting_first_report", "wait")
			if view.GetLastObservation() != nil || view.GetLastVerified() != nil {
				t.Fatalf("rejected readback surfaced in revision status: %v", view)
			}
		})
	}
	responseMode.Store(d6Confirmed)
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
	if calls.Load() != 4 || resolver.calls.Load() != 4 {
		t.Fatalf("owner and resolver calls = %d/%d, want 4/4", calls.Load(), resolver.calls.Load())
	}
	owner.Close()
	replayed, err := submit()
	if err != nil || !proto.Equal(accepted, replayed) || resolver.calls.Load() != 4 {
		t.Fatalf("offline replay = %v (%v), resolver calls = %d", replayed, err, resolver.calls.Load())
	}
	assertStored(1)
	assertStatus("ready", "ready")
}

func serveD6Workload(w http.ResponseWriter, req *http.Request, placement *d6Placement, facts *statusOwnerSnapshot, mode int32) {
	const wireTime = "2006-01-02T15:04:05.000000000Z"
	var packet struct {
		Version   int            `json:"version"`
		RequestID string         `json:"requestId"`
		Scope     map[string]any `json:"scope"`
		Items     []struct {
			ItemID   string            `json:"itemId"`
			Target   store.FenceTarget `json:"target"`
			Kind     string            `json:"kind"`
			Selector struct {
				ComponentID string   `json:"componentId"`
				InstanceIDs []string `json:"instanceIds"`
				ObservedAt  string   `json:"observedAt"`
			} `json:"selector"`
		} `json:"items"`
	}
	if placement == nil || facts == nil || req.Method != http.MethodPost || req.URL.Path != "/v1/readback" ||
		req.Header.Get("Authorization") != "" || json.NewDecoder(req.Body).Decode(&packet) != nil ||
		packet.Version != 1 || packet.RequestID == "" || len(packet.Items) != 1 {
		http.Error(w, "unexpected owner request", http.StatusBadRequest)
		return
	}
	item := packet.Items[0]
	address, _ := packet.Scope["address"].(map[string]any)
	if item.ItemID == "" || item.Target != placement.target || item.Kind != statusevidence.KindInstances ||
		item.Selector.ComponentID != placement.component || !slices.Equal(item.Selector.InstanceIDs, []string{placement.instance}) ||
		item.Selector.ObservedAt != placement.observed.Format(wireTime) || packet.Scope["installationId"] != fenceAudience ||
		packet.Scope["assignmentGeneration"] != strconv.FormatInt(facts.scope.AssignmentGeneration, 10) ||
		packet.Scope["specRevision"] != strconv.FormatInt(facts.scope.SpecRevision, 10) ||
		packet.Scope["protectedTargetsDigest"] != facts.scope.ProtectedTargetsDigest ||
		address["accountId"] != fixtureAccount || address["projectId"] != fixtureProject ||
		address["applicationId"] != fixtureApplication || address["environmentId"] != fixtureEnvironment {
		http.Error(w, "unexpected owner scope or selector", http.StatusBadRequest)
		return
	}

	instance := facts.instance
	measured := facts.observed
	if mode == d6WrongScope {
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
			"snapshotId": "d6-workload-snapshot", "measuredAt": measured.Format(wireTime), "readAt": measured.Format(wireTime),
			"validFrom": measured.Add(-time.Second).Format(wireTime), "validThrough": measured.Format(wireTime),
			"data": map[string]any{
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
			},
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"version": packet.Version, "requestId": packet.RequestID, "scope": packet.Scope, "results": []any{result},
	})
}

func d6ReadbackOwner(t *testing.T, handler http.HandlerFunc) (*httptest.Server, effectreadback.OwnerConfig) {
	t.Helper()
	const ownerURI = "spiffe://fixture.iori/owners/workloads"
	const readerURI = "spiffe://fixture.iori/services/iori-readback"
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
	return server, effectreadback.OwnerConfig{
		ID: "workload-owner", Origin: server.URL, PeerURI: ownerURI, RootCAs: roots, ClientCertificate: client,
	}
}

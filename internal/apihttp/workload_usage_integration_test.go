// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/grpc/codes"

	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadusage"
	"github.com/PRO-Robotech/iori/internal/workloadusage/contract"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type usageOwnerFixture struct{ *statusOwnerFixture }

func (a usageOwnerFixture) VerifyCurrentWorkload(_ context.Context, query statusevidence.CurrentWorkload) error {
	expected := a.expected.Load()
	if expected == nil || query.Scope != expected.scope || !query.ObservedAt.Equal(expected.observed) ||
		len(query.Point.Instances) != 1 || query.Point.Instances[0].Backend != expected.instance.Backend {
		return statusevidence.ErrCurrentWorkloadMismatch
	}
	return nil
}

type usageMetricsFixture func(workloadusage.Selection) (map[string]workloadusage.PodMeasurement, error)

func (m usageMetricsFixture) Read(_ context.Context, q workloadusage.Selection) (map[string]workloadusage.PodMeasurement, error) {
	return m(q)
}

func TestWorkloadUsageLifecycle(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("run scripts/test-dl01.sh '^TestWorkloadUsageLifecycle$'")
	}
	const dbName = "iori_workload_usage_test"
	admin := newTestDatabase(t, socket, dbName)
	mustExec(t, admin, `CREATE ROLE iori_usage_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION`)
	mustExec(t, admin, `GRANT iori_runtime TO iori_usage_runtime`)
	mustExec(t, admin, `INSERT INTO iori.applications (account_id,project_id,application_id,name,confirmed)
		VALUES ($1,$2,$3,'resource-app',true)`, fixtureAccount, fixtureProject, fixtureApplication)
	mustExec(t, admin, `INSERT INTO iori.environments (account_id,project_id,application_id,environment_id,name,confirmed)
		VALUES ($1,$2,$3,$4,'resource-env',true)`, fixtureAccount, fixtureProject, fixtureApplication, fixtureEnvironment)

	auth := &assignmentAuthorities{testAuthorities: new(testAuthorities)}
	repo, err := store.New(testPoolInDB(t, socket, "iori_usage_runtime", dbName), auth)
	if err != nil {
		t.Fatal(err)
	}
	fences := newBarrierFixture(t)
	svc := assignmentService(t, repo, auth, fences, service.SpecRules{CurrentVersion: spec.Version2, Normalize: spec.NormalizeV1})
	svc, err = svc.WithRouteReferences(new(routeAuthorityFixture))
	if err != nil {
		t.Fatal(err)
	}
	owners := usageOwnerFixture{new(statusOwnerFixture)}
	svc, err = svc.WithStatusReports(repo, owners)
	if err != nil {
		t.Fatal(err)
	}
	const pod = "12345678-abcd-4234-abcd-123456789abc"
	var start, end time.Time
	var reads atomic.Int32
	var revokeDuringRead atomic.Bool
	svc, err = svc.WithWorkloadUsage(repo, usageMetricsFixture(func(q workloadusage.Selection) (map[string]workloadusage.PodMeasurement, error) {
		reads.Add(1)
		if q.ClusterID != "test-cluster" || !q.Start.Equal(start) || !q.End.Equal(end) || !slices.Equal(q.PodUIDs, []string{pod}) {
			t.Errorf("metrics query did not use the two exact owner proofs: %+v", q)
		}
		if revokeDuringRead.Load() {
			auth.lateIdentityRefusal.Store(true)
		}
		point := workloadusage.PodMeasurement{
			CPUMillicores: 120, MemoryBytes: 64 << 20, From: q.Start, Through: q.End,
		}
		if q.IncludeIO {
			point.Network = &workloadusage.NetworkRates{Receive: 3, Transmit: 0}
		}
		return map[string]workloadusage.PodMeasurement{pod: point}, nil
	}), "test-cluster")
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	server := serveAssignmentHTTPS(t, svc, auth)
	request := func(method, path, body, key string) httpResult {
		return callHTTP(ctx, server.Client(), server.URL, method, path, body, key, fixtureToken)
	}
	resourcePath := environmentPath + "/resources"
	readUsage := func(want string) contract.Snapshot {
		t.Helper()
		response := request(http.MethodGet, resourcePath, "", "")
		var view contract.Snapshot
		if response.err != nil || response.status != http.StatusOK || json.Unmarshal(response.body, &view) != nil ||
			!view.Valid(fixtureEnvironment) || len(view.Components) != 1 || view.Components[0].Status != want {
			t.Fatalf("want %s, got HTTP %d %s (%v)", want, response.status, response.body, response.err)
		}
		if strings.Contains(string(response.body), pod) {
			t.Fatal("public resource usage exposed a private Pod UID")
		}
		return view
	}
	env := new(ioriv1.EnvironmentView)
	request(http.MethodGet, environmentPath, "", "").decode(t, env)
	request(http.MethodPost, environmentPath+":replaceSpec", replaceBody(routeWebSpec(8080, fixtureRouteA, "v1"), env.GetWritePrecondition()),
		"usage-commit-first-spec").decode(t, new(operation.Operation))
	readUsage(contract.Unassigned)
	assign := fmt.Sprintf(`{"controllerSubjectId":%q,"expectedGeneration":"0"}`, controllerA)
	request(http.MethodPost, assignPath, assign, "usage-assign-controller").decode(t, new(operation.Operation))

	private, _ := serveAssignmentControllers(t, svc, auth)
	controller := ioriv1.NewInternalControllerServiceClient(private)
	targetRequest := &ioriv1.GetTargetRequest{EnvironmentId: fixtureEnvironment}
	target, err := controller.GetTarget(barrierActor(ctx, controllerA, ""), targetRequest)
	if err != nil {
		t.Fatal(err)
	}
	activated, err := controller.ReportAssignmentBarrier(barrierActor(ctx, controllerA, "usage-confirm-barrier"),
		fences.report(t, target, 1, time.Minute))
	checkBarrierReceipt(t, activated, err, 1)
	target, err = controller.GetTarget(barrierActor(ctx, controllerA, ""), targetRequest)
	if err != nil {
		t.Fatal(err)
	}
	submit := func(sequence int64, at time.Time, uid string) {
		t.Helper()
		owner, report := statusSnapshot(t, target, sequence, at)
		owner.instance.InstanceID, owner.instance.Backend.PodUID = uid, uid
		owner.route.Destinations[0].Backend.PodUID = uid
		owner.route.Destinations[0].Instance = &owner.instance
		owner.route.Probe.Backend.PodUID = uid
		report.Components[0].ReadyInstances[0].InstanceId = uid
		report.Components[0].Route.ActiveDestinations[0].InstanceId = uid
		owners.expected.Store(owner)
		op, err := controller.ReportStatus(barrierActor(ctx, controllerA, ids.NewID("ior")),
			&ioriv1.ReportStatusRequest{EnvironmentId: fixtureEnvironment, Report: report})
		if err != nil || !op.GetDone() {
			t.Fatalf("resource owner report did not commit: %v", err)
		}
	}

	start = time.Now().UTC().Truncate(time.Millisecond)
	submit(1, start, pod)
	readUsage(contract.AwaitingOwner)
	end = time.Now().UTC().Truncate(time.Millisecond)
	submit(2, end, pod)
	plain := readUsage(contract.Available).Components[0]
	verified := plain.Usage
	if verified == nil || *verified.CPUMillicores != 120 || *verified.MemoryWorkingSetBytes != 64<<20 || verified.PodCount != 1 || reads.Load() != 1 {
		t.Fatalf("unexpected workload measurements: %+v (%d reads)", verified, reads.Load())
	}
	if plain.Network != nil || plain.BlockIO != nil {
		t.Fatal("the original resource view acquired unrequested I/O fields")
	}
	ioreq, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+resourcePath, nil)
	if err != nil {
		t.Fatal(err)
	}
	ioreq.Header.Set("Authorization", "Bearer "+fixtureToken)
	ioreq.Header.Set("Prefer", contract.IOPreference)
	ioresp, err := server.Client().Do(ioreq)
	if err != nil {
		t.Fatal(err)
	}
	var extended contract.Snapshot
	err = json.NewDecoder(ioresp.Body).Decode(&extended)
	ioresp.Body.Close()
	if err != nil || ioresp.StatusCode != http.StatusOK || ioresp.Header.Get("Preference-Applied") != contract.IOPreference ||
		!extended.Valid(fixtureEnvironment) || len(extended.Components) != 1 {
		t.Fatalf("unexpected negotiated response: %d, %+v, %v", ioresp.StatusCode, extended, err)
	}
	component := extended.Components[0]
	if component.Network == nil || component.Network.Status != contract.Available || *component.Network.ReceiveBytesPerSecond != 3 ||
		*component.Network.TransmitBytesPerSecond != 0 || component.BlockIO == nil || component.BlockIO.Status != contract.NoSamples {
		t.Fatalf("I/O measurements and their independent status: %+v", component)
	}
	status := request(http.MethodGet, statusPath, "", "")
	if status.status != http.StatusOK || strings.Contains(string(status.body), pod) {
		t.Fatal("existing status leaked the private proof")
	}
	request(http.MethodGet, resourcePath+"?pod="+pod, "", "").fail(t, 400, codes.InvalidArgument, "BAD_REQUEST")
	revokeDuringRead.Store(true)
	revoked := request(http.MethodGet, resourcePath, "", "")
	revoked.fail(t, 401, codes.Unauthenticated, "AUTHN_REQUIRED")
	if strings.Contains(string(revoked.body), "cpuMillicores") {
		t.Fatal("a revoked credential received usage data")
	}
	revokeDuringRead.Store(false)
	auth.lateIdentityRefusal.Store(false)
	submit(3, time.Now().UTC().Truncate(time.Millisecond), "12345678-abcd-4234-abcd-123456789abd")
	readUsage(contract.OwnerChanged)
	if reads.Load() != 3 {
		t.Fatal("a replaced Pod UID reached the metrics backend without two proofs")
	}
}

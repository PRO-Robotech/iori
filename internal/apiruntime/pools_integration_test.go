// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apiserver"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	poolFenceAudience  = "runtime-pools"
	poolFenceOwner     = "runtime-workload-owner"
	poolFenceKeyID     = "runtime-fence-key"
	poolFenceMechanism = "previous_writer_stopped"
	poolWorkerSpec     = `{"schemaVersion":"1","components":[{"componentId":"worker","kind":"worker",` +
		`"image":"registry.example/catalog@sha256:1111111111111111111111111111111111111111111111111111111111111111"}]}`
)

func TestRuntimePublicationWithNativePostgres(t *testing.T) {
	ctx := t.Context()
	admin, ordinary := runtimeDatabase(t)
	controller, err := pgxpool.NewWithConfig(ctx, admin)
	if err != nil {
		t.Fatal(err)
	}
	defer controller.Close()
	var calls atomic.Int32
	wal := runtimeWAL{catalog: controller, calls: &calls}
	ordinary.MaxConns = 4
	pools, err := openRuntimePools(ctx, ordinary, nil, wal)
	if err != nil {
		t.Fatal(err)
	}
	defer pools.close()
	if calls.Load() != 0 {
		t.Fatal("startup requested a grant")
	}
	trusted, err := store.RuntimeAuthority(wal, nil)
	if err != nil {
		t.Fatal(err)
	}
	probe, err := store.New(pools.probes, trusted)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pools.ordinary.Exec(ctx, `SELECT version FROM iori.schema_migrations`); err == nil {
		t.Fatal("API can still read the migration ledger")
	}
	if _, err := pools.ordinary.Exec(ctx, `SELECT version FROM iori_api_readiness.schema_migrations`); err == nil {
		t.Fatal("API can read the controller view")
	}
	sessions := map[*pgxpool.Pool]int32{}
	read := func(t *testing.T, pool *pgxpool.Pool) {
		t.Helper()
		var pid int32
		if err := pool.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
			t.Fatal(err)
		}
		if before := sessions[pool]; before != 0 && pid != before {
			t.Fatalf("reconnected after recovery: %d -> %d", before, pid)
		}
		sessions[pool] = pid
	}
	for _, pool := range []*pgxpool.Pool{pools.ordinary, pools.heavy, pools.reports} {
		read(t, pool)
	}
	if db, durable := probe.CheckReadiness(ctx, nil); db != nil || durable != nil {
		t.Fatalf("readiness with no ledger access: %v %v", db, durable)
	}
	if _, err := controller.Exec(ctx, `CREATE ROLE iori_test_elevated NOLOGIN BYPASSRLS`); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := controller.Exec(context.Background(), `DROP ROLE iori_test_elevated`); err != nil {
			t.Error(err)
		}
	}()
	if _, err := controller.Exec(ctx, `GRANT iori_test_elevated TO iori_runtime_fixture WITH INHERIT FALSE, SET TRUE`); err != nil {
		t.Fatal(err)
	}
	if db, _ := probe.CheckReadiness(ctx, nil); !errors.Is(db, store.ErrWALAuthorityUnavailable) {
		t.Fatalf("stale readiness: %v", db)
	}
	for pool := range sessions {
		if err := pool.Ping(ctx); !errors.Is(err, store.ErrWALAuthorityUnavailable) {
			t.Fatalf("withdrawn grant admitted direct SQL: %v", err)
		}
		called := false
		err := store.WithWAL(ctx, pool, trusted, pgx.ReadCommitted, pgx.ReadOnly, func(pgx.Tx) (bool, error) { called = true; return false, nil })
		if called || !errors.Is(err, store.ErrWALAuthorityUnavailable) {
			t.Fatalf("withdrawn grant admitted transaction: %v %v", called, err)
		}
	}
	if _, err := controller.Exec(ctx, `REVOKE iori_test_elevated FROM iori_runtime_fixture`); err != nil {
		t.Fatal(err)
	}
	for pool := range sessions {
		read(t, pool)
	}
	if db, durable := probe.CheckReadiness(ctx, nil); db != nil || durable != nil {
		t.Fatalf("recovered readiness: %v %v", db, durable)
	}
}

func TestTrustedBuildRuntimeReportLanes(t *testing.T) {
	ctx := t.Context()
	admin, ordinary := runtimeDatabase(t)
	management, err := pgxpool.NewWithConfig(ctx, admin)
	if err != nil {
		t.Fatal(err)
	}
	defer management.Close()
	ordinary.MaxConns = 12
	const reportUser = "iori_verified_report_fixture"
	if _, err := management.Exec(ctx, `CREATE ROLE iori_verified_report_fixture LOGIN
        IN ROLE iori_runtime, iori_barrier_verifier NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION`); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := management.Exec(cleanup, `DROP ROLE iori_verified_report_fixture`); err != nil {
			t.Errorf("clean report login: %v", err)
		}
	}()
	report := ordinary.Copy()
	report.ConnConfig.User = reportUser
	t.Run("base profile rejects a verifier login", func(t *testing.T) {
		base, err := openRuntimePools(t.Context(), report, nil, runtimeWAL{catalog: management})
		if base != nil {
			err = base.ordinary.Ping(ctx)
			base.close()
		}
		if err == nil {
			t.Fatal("base runtime obtained a controller report verifier connection")
		}
	})
	profile := &TrustedBuildTransitionConfig{ReportDatabase: report}
	for _, test := range []struct {
		name   string
		config *pgxpool.Config
	}{
		{"unprivileged report connection", ordinary},
		{"other database in the same PostgreSQL system", report.Copy()},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.config != ordinary {
				test.config.ConnConfig.Database = "postgres"
			}
			denied := &TrustedBuildTransitionConfig{ReportDatabase: test.config}
			pools, err := openRuntimePools(ctx, ordinary, denied, runtimeWAL{catalog: management})
			if pools != nil {
				pools.close()
			}
			if err == nil {
				t.Fatal("incorrect report connection was admitted")
			}
		})
	}

	pools, err := openRuntimePools(ctx, ordinary, profile, runtimeWAL{catalog: management})
	if err != nil {
		t.Fatal(err)
	}
	defer pools.close()
	for _, entry := range pools.entries() {
		wanted := ordinary.ConnConfig.User
		if entry.name == "reports" || entry.name == "report_probes" {
			wanted = reportUser
		}
		var username string
		if err := (*entry.pool).QueryRow(ctx, `SELECT session_user`).Scan(&username); err != nil || username != wanted {
			t.Fatalf("incorrect %s pool login: %q (%v)", entry.name, username, err)
		}
	}
	authority, err := store.RuntimeAuthority(runtimeWAL{catalog: management}, pools.reports)
	if err != nil {
		t.Fatal(err)
	}
	probe, err := store.New(pools.probes, authority)
	if err != nil {
		t.Fatal(err)
	}
	if db, _ := probe.CheckReadiness(ctx, nil); !errors.Is(db, store.ErrWALAuthorityUnavailable) {
		t.Fatalf("omitted report probe: %v", db)
	}
	t.Run("saturated_report_pool_still_probes_the_report_login", func(t *testing.T) {
		var total int32
		for _, entry := range pools.entries() {
			total += (*entry.pool).Stat().MaxConns()
		}
		if total != 12 {
			t.Fatalf("changed total pool budget: %d", total)
		}
		holdRuntimePool(t, measuredRuntimePool{"reports", pools.reports, 3}, map[int32]string{})
		deadline, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if db, durable := probe.CheckReadiness(deadline, pools.reportProbes); db != nil || durable != nil {
			t.Fatalf("report readiness competed for serving slots: %v %v", db, durable)
		}
	})
	if _, err := management.Exec(ctx, `REVOKE iori_barrier_verifier FROM iori_verified_report_fixture`); err != nil {
		t.Fatal(err)
	}
	if err := pools.ordinary.Ping(ctx); err != nil {
		t.Fatalf("unrelated ordinary access closed: %v", err)
	}
	if db, _ := probe.CheckReadiness(ctx, pools.reportProbes); !errors.Is(db, store.ErrWALAuthorityUnavailable) {
		t.Fatalf("readiness missed revoked report role: %v", db)
	}
	if err := pools.reports.Ping(ctx); !errors.Is(err, store.ErrWALAuthorityUnavailable) {
		t.Fatalf("already open verified session after withdrawal: %v", err)
	}
	pools.reports.Reset()
	check, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := pools.reports.Ping(check); err == nil {
		t.Fatal("replacement report connection opened without verifier membership")
	}
	if _, err := management.Exec(ctx, `GRANT iori_barrier_verifier TO iori_verified_report_fixture`); err != nil {
		t.Fatal(err)
	}
	if db, durable := probe.CheckReadiness(ctx, pools.reportProbes); db != nil || durable != nil {
		t.Fatalf("restored report readiness: %v %v", db, durable)
	}
}

type cliOnlyWAL struct {
	runtimeWAL
	cli *runtimePoolWAL
}

func (w cliOnlyWAL) ForDatabaseContract(contract store.DatabaseContract, db, login uint32) store.WALAuthority {
	if contract == store.ContractCLILogin && db != 0 && login != 0 {
		return w.cli
	}
	return w.runtimeWAL.ForDatabaseContract(contract, db, login)
}

func TestRuntimeCLISessionUsesOnlyItsOwnPublication(t *testing.T) {
	_, profile := runtimeDatabase(t)
	var offline atomic.Bool
	offline.Store(true)
	var checks atomic.Int32
	source := cliOnlyWAL{runtimeWAL: runtimeWAL{offline: &offline, calls: &checks}, cli: &runtimePoolWAL{}}
	pools, err := openRuntimePools(t.Context(), profile, nil, source)
	if err != nil {
		t.Fatal(err)
	}
	defer pools.close()
	cli, err := store.RequireDatabaseContract(source, store.ContractCLILogin)
	if err != nil {
		t.Fatal(err)
	}
	err = store.WithWAL(t.Context(), pools.ordinary, cli, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		_, err := tx.Exec(t.Context(), `SELECT 1`)
		return true, err
	})
	if err != nil || source.cli.opened.Load() != 1 || source.cli.confirmed.Load() != 1 || checks.Load() != 0 {
		t.Fatalf("unexpected CLI publication traffic: opened=%d, confirmed=%d, metadata=%d, err=%v", source.cli.opened.Load(), source.cli.confirmed.Load(), checks.Load(), err)
	}
	if err := pools.ordinary.Ping(t.Context()); !errors.Is(err, store.ErrWALAuthorityUnavailable) || checks.Load() != 1 {
		t.Fatalf("independent metadata query used CLI grant: %d %v", checks.Load(), err)
	}
}

func TestAPIRuntimePoolIsolation(t *testing.T) {
	_, database := runtimeDatabase(t)
	database.MaxConns = 12
	var catalogGate atomic.Pointer[runtimeCatalogGate]
	api, ports, public, controller, publicToken, privateToken, fenceKey, wal := startRuntimePoolFixture(t, database, &catalogGate)
	if api.pools == nil {
		t.Fatal("API runtime has no request pools")
	}
	pools := []measuredRuntimePool{
		{"ordinary", api.pools.ordinary, 5},
		{"heavy", api.pools.heavy, 3},
		{"reports", api.pools.reports, 3},
		{"probes", api.pools.probes, 1},
	}
	for _, pool := range pools {
		if pool.pool == nil {
			t.Fatalf("%s pool is missing", pool.name)
		}
		if max := pool.pool.Stat().MaxConns(); max != pool.max {
			t.Fatalf("%s pool limit %d, want %d", pool.name, max, pool.max)
		}
		if err := pool.pool.Ping(t.Context()); err != nil || pool.pool.Stat().TotalConns() == 0 {
			t.Fatalf("%s first use did not open a serving connection: %v", pool.name, err)
		}
	}
	t.Run("distinct_postgresql_sessions", func(t *testing.T) {
		backends := make(map[int32]string)
		for _, pool := range pools {
			holdRuntimePool(t, pool, backends)
		}
		if len(backends) != 12 {
			t.Fatalf("have %d simultaneous PostgreSQL backends, want 12", len(backends))
		}
	})

	origin := "https://" + ports[0]
	environmentPath := origin + "/iori/v1/environments/" + runtimeEnv
	catalogPath := origin + "/iori/v1/applications?projectId=" + runtimeProject
	publicGet := func(t *testing.T) *ioriv1.EnvironmentView {
		t.Helper()
		view := new(ioriv1.EnvironmentView)
		requireRuntimePoolHTTP(t, public, http.MethodGet, environmentPath, publicToken, "", "", view)
		if view.GetEnvironment().GetId() != runtimeEnv || view.GetWritePrecondition() == "" {
			t.Fatalf("environment response is missing the canonical ID or write precondition: %v", view)
		}
		return view
	}
	catalog := func(t *testing.T) {
		t.Helper()
		page := new(ioriv1.ListApplicationsResponse)
		requireRuntimePoolHTTP(t, public, http.MethodGet, catalogPath, publicToken, "", "", page)
		if apps := page.GetApplications(); len(apps) != 1 || apps[0].GetId() != runtimeApp {
			t.Fatalf("unexpected application catalog: %v", page)
		}
	}
	ready := func(t *testing.T) {
		t.Helper()
		measureRuntimePool(t, pools, api.pools.probes, func() {
			acquisitions := api.pools.probes.Stat().AcquireCount()
			opened, confirmed, observed := wal.opened.Load(), wal.confirmed.Load(), wal.observed.Load()
			requireRuntimePoolReady(t, ports[2])
			if api.pools.probes.Stat().AcquireCount() != acquisitions+1 ||
				wal.opened.Load() != opened || wal.confirmed.Load() != confirmed || wal.observed.Load() != observed+1 {
				t.Fatal("readiness must read one WAL observation without opening or confirming a transaction")
			}
		})
	}
	view := publicGet(t)
	replace := new(operation.Operation)
	requireRuntimePoolHTTP(t, public, http.MethodPost, environmentPath+":replaceSpec", publicToken,
		"runtime-pools-replace-v1", fmt.Sprintf(`{"writePrecondition":%q,"spec":%s}`, view.GetWritePrecondition(), poolWorkerSpec), replace)
	saved := new(ioriv1.ReplaceSpecReceipt)
	requireRuntimePoolReceipt(t, replace, nil, saved)
	if saved.GetRevision() != 1 || saved.GetResult() != store.ResultSaved {
		t.Fatalf("expected first saved declaration: %v", saved)
	}
	assigned := new(operation.Operation)
	requireRuntimePoolHTTP(t, public, http.MethodPost, environmentPath+":assignController", publicToken,
		"runtime-pools-assignment-v1", `{"controllerSubjectId":"runtime-caller","expectedGeneration":"0"}`, assigned)
	pending := new(ioriv1.AssignmentReceipt)
	requireRuntimePoolReceipt(t, assigned, nil, pending)
	if pending.GetGeneration() != 1 || pending.GetResult() != store.ResultRequested {
		t.Fatalf("expected first pending assignment: %v", pending)
	}

	var lastObservation time.Time
	report := func(t *testing.T, sequence int64) {
		t.Helper()
		measureRuntimePool(t, pools, api.pools.reports, func() {
			before := wal.confirmed.Load()
			observed := time.Now().UTC().Truncate(time.Millisecond)
			if !observed.After(lastObservation) {
				observed = lastObservation.Add(time.Millisecond)
			}
			lastObservation = observed
			call, cancel := runtimePoolControllerCall(t, privateToken, fmt.Sprintf("runtime-pools-status-%d", sequence))
			defer cancel()
			op, err := controller.ReportStatus(call, &ioriv1.ReportStatusRequest{
				EnvironmentId: runtimeEnv,
				Report: &ioriv1.StatusReport{
					AssignmentGeneration: pending.GetGeneration(), SpecRevision: saved.GetRevision(),
					Sequence: sequence, ObservedAt: timestamppb.New(observed),
					Components: []*ioriv1.ComponentObservation{{ComponentId: "worker", Kind: "worker", State: "pending"}},
				},
			})
			receipt := new(ioriv1.StatusReceipt)
			requireRuntimePoolReceipt(t, op, err, receipt)
			if receipt.GetSequence() != sequence || receipt.GetAssignmentGeneration() != pending.GetGeneration() ||
				receipt.GetSpecRevision() != saved.GetRevision() || receipt.GetResult() != store.ResultAccepted ||
				wal.confirmed.Load() <= before {
				t.Fatalf("expected a WAL-confirmed status report %d: %v", sequence, receipt)
			}
		})
	}
	if !t.Run("ordinary_connections_occupied", func(t *testing.T) {
		holdRuntimePool(t, pools[0], make(map[int32]string))
		measureRuntimePool(t, pools, api.pools.reports, func() {
			before := wal.confirmed.Load()
			call, cancel := runtimePoolControllerCall(t, privateToken, "runtime-pools-barrier-v1")
			defer cancel()
			op, err := controller.ReportAssignmentBarrier(call, runtimePoolBarrier(t, fenceKey, pending.GetGeneration(), saved.GetRevision()))
			barrier := new(ioriv1.BarrierReceipt)
			requireRuntimePoolReceipt(t, op, err, barrier)
			if barrier.GetAssignmentGeneration() != pending.GetGeneration() || barrier.GetResult() != store.ResultActivated ||
				wal.confirmed.Load() <= before {
				t.Fatalf("expected a WAL-confirmed assignment activation: %v", barrier)
			}
		})
		report(t, 1)
		ready(t)
		measureRuntimePool(t, pools, api.pools.heavy, func() { catalog(t) })
	}) {
		return
	}
	t.Run("heavy_connections_occupied", func(t *testing.T) {
		holdRuntimePool(t, pools[1], make(map[int32]string))
		measureRuntimePool(t, pools, api.pools.ordinary, func() {
			if current := publicGet(t).GetCurrent().GetRevision(); current != saved.GetRevision() {
				t.Fatalf("ordinary Get read revision %d, want %d", current, saved.GetRevision())
			}
		})
		report(t, 2)
		ready(t)

		before := api.pools.heavy.Stat().CanceledAcquireCount()
		status, body := runtimeRefRequest(t, public, http.MethodGet, catalogPath, publicToken, "", "")
		if status != http.StatusServiceUnavailable || !strings.Contains(string(body), "DEPENDENCY_UNAVAILABLE") ||
			api.pools.heavy.Stat().CanceledAcquireCount() <= before {
			t.Fatalf("catalog should time out acquiring from the occupied heavy pool, got HTTP %d (%s)", status, body)
		}
	})
	measureRuntimePool(t, pools, api.pools.heavy, func() { catalog(t) })

	for _, refuseWAL := range []bool{false, true} {
		name := "catalog_permissions_release_sql"
		if refuseWAL {
			name = "final_wal_approval_fences_catalog"
		}
		t.Run(name, func(t *testing.T) {
			const lists = 3
			gate := &runtimeCatalogGate{entered: make(chan struct{}, lists), release: make(chan struct{})}
			catalogGate.Store(gate)
			defer func() {
				catalogGate.Store(nil)
				wal.refuseConfirmation.Store(false)
				select {
				case <-gate.release:
				default:
					close(gate.release)
				}
			}()
			type listResult struct {
				status int
				body   []byte
				err    error
			}
			results := make(chan listResult, lists)
			for range lists {
				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, catalogPath, nil)
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Authorization", "Bearer "+publicToken)
				go func() {
					response, err := public.Do(req)
					if err != nil {
						results <- listResult{err: err}
						return
					}
					defer response.Body.Close()
					body, err := io.ReadAll(io.LimitReader(response.Body, 32<<10))
					results <- listResult{status: response.StatusCode, body: body, err: err}
				}()
			}
			entered, cancelEntered := context.WithTimeout(t.Context(), time.Second)
			defer cancelEntered()
			for range lists {
				select {
				case <-gate.entered:
				case <-entered.Done():
					t.Fatal("catalog requests did not reach the candidate permission gate")
				}
			}
			if acquired := api.pools.heavy.Stat().AcquiredConns(); acquired != 0 {
				t.Fatalf("catalog held %d SQL sessions during permission checks", acquired)
			}
			if refuseWAL {
				wal.refuseConfirmation.Store(true)
			} else {
				wait, cancelWait := context.WithTimeout(t.Context(), 150*time.Millisecond)
				defer cancelWait()
				req, err := http.NewRequestWithContext(wait, http.MethodGet, catalogPath, nil)
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Authorization", "Bearer "+publicToken)
				response, err := public.Do(req)
				if response != nil {
					_ = response.Body.Close()
				}
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("fourth list did not wait for a catalog slot: %v", err)
				}
				select {
				case <-gate.entered:
					t.Fatal("fourth list reached IAM while all catalog slots were held")
				default:
				}
				precondition := publicGet(t).GetWritePrecondition()
				operationReply := new(operation.Operation)
				requireRuntimePoolHTTP(t, public, http.MethodPost, environmentPath+":replaceSpec", publicToken,
					"runtime-pools-replace-while-catalog-waits", fmt.Sprintf(`{"writePrecondition":%q,"spec":%s}`, precondition, poolWorkerSpec), operationReply)
				receipt := new(ioriv1.ReplaceSpecReceipt)
				requireRuntimePoolReceipt(t, operationReply, nil, receipt)
				if receipt.GetRevision() != saved.GetRevision() {
					t.Fatalf("unchanged spec returned an unexpected revision: %v", receipt)
				}
			}
			close(gate.release)
			for range lists {
				result := <-results
				if result.err != nil {
					t.Fatal(result.err)
				}
				if refuseWAL {
					body := string(result.body)
					if result.status != http.StatusServiceUnavailable || !strings.Contains(body, "DEPENDENCY_UNAVAILABLE") ||
						strings.Contains(body, "applications") || strings.Contains(body, "nextPageToken") {
						t.Fatalf("unconfirmed WAL exposed a catalog page: HTTP %d (%s)", result.status, result.body)
					}
					continue
				}
				page := new(ioriv1.ListApplicationsResponse)
				if err := protojson.Unmarshal(result.body, page); err != nil || result.status != http.StatusOK ||
					len(page.GetApplications()) != 1 || page.GetApplications()[0].GetId() != runtimeApp {
					t.Fatalf("unexpected catalog after permission checks: HTTP %d (%s), %v", result.status, result.body, err)
				}
			}
		})
	}
}

type measuredRuntimePool struct {
	name string
	pool *pgxpool.Pool
	max  int32
}

func holdRuntimePool(t *testing.T, pool measuredRuntimePool, backends map[int32]string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	for range pool.max {
		conn, err := pool.pool.Acquire(ctx)
		if err != nil {
			t.Fatalf("acquire %s PostgreSQL session: %v", pool.name, err)
		}
		t.Cleanup(conn.Release)
		var pid int32
		if err := conn.QueryRow(ctx, "SELECT pg_catalog.pg_backend_pid()").Scan(&pid); err != nil {
			t.Fatalf("read %s PostgreSQL backend PID: %v", pool.name, err)
		}
		if other, ok := backends[pid]; ok || pid <= 0 {
			t.Fatalf("PostgreSQL backend %d is not distinct for pool %s (previous pool %s)", pid, pool.name, other)
		}
		backends[pid] = pool.name
	}
	if acquired := pool.pool.Stat().AcquiredConns(); acquired != pool.max {
		t.Fatalf("%s pool acquired %d sessions, want %d", pool.name, acquired, pool.max)
	}
}

func measureRuntimePool(t *testing.T, pools []measuredRuntimePool, want *pgxpool.Pool, call func()) {
	t.Helper()
	before := make([]int64, len(pools))
	for i, pool := range pools {
		before[i] = pool.pool.Stat().AcquireCount()
	}
	call()
	for i, pool := range pools {
		delta := pool.pool.Stat().AcquireCount() - before[i]
		if (pool.pool == want && delta <= 0) || (pool.pool != want && delta != 0) {
			t.Fatalf("unexpected successful PostgreSQL acquisitions from %s: %d (expected pool: %t)", pool.name, delta, pool.pool == want)
		}
	}
}

func requireRuntimePoolHTTP(t *testing.T, client *http.Client, method, path, token, key, body string, reply proto.Message) {
	t.Helper()
	code, raw := runtimeRefRequest(t, client, method, path, token, key, body)
	if code != http.StatusOK {
		t.Fatalf("%s %s: HTTP %d (%s)", method, path, code, raw)
	}
	if err := protojson.Unmarshal(raw, reply); err != nil {
		t.Fatalf("%s %s: decode reply: %v", method, path, err)
	}
}

func requireRuntimePoolReady(t *testing.T, operationsPort string) {
	t.Helper()
	client := &http.Client{Timeout: 2 * time.Second}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+operationsPort+"/readyz", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var ready struct {
		Status         string
		MutationsReady bool
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1024)).Decode(&ready); err != nil ||
		response.StatusCode != http.StatusOK || ready.Status != "ready" || !ready.MutationsReady {
		t.Fatalf("readiness HTTP %d, status=%q, mutationsReady=%t: %v",
			response.StatusCode, ready.Status, ready.MutationsReady, err)
	}
}

func requireRuntimePoolReceipt(t *testing.T, op *operation.Operation, err error, receipt proto.Message) {
	t.Helper()
	if err != nil || !op.GetDone() || op.GetId() == "" || op.GetResponse() == nil {
		t.Fatalf("expected a terminal operation: %v (%v)", op, err)
	}
	if err := op.GetResponse().UnmarshalTo(receipt); err != nil {
		t.Fatalf("decode terminal receipt: %v", err)
	}
}

func runtimePoolControllerCall(t *testing.T, token, key string) (context.Context, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	return metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token, "idempotency-key", key), cancel
}

type runtimePoolOwners struct{ runtimeOwners }

func (runtimePoolOwners) ApplicationConfirmed(_ context.Context, address store.Address) (bool, error) {
	return address == (store.Address{AccountID: runtimeAccount, ProjectID: runtimeProject, ApplicationID: runtimeApp}), nil
}

func (runtimePoolOwners) PlanAssignment(_ context.Context, query service.AssignmentPlanQuery) (service.AssignmentPlan, error) {
	return service.AssignmentPlan{
		Address: query.Address, ControllerSubjectID: query.ControllerSubjectID, Generation: query.Generation,
		Revision: query.Revision, Targets: []store.FenceTarget{{Kind: "workloads", TargetID: poolFenceOwner}},
	}, nil
}

func (runtimePoolOwners) ReadStatusEvidence(context.Context, statusevidence.ReadRequest) (statusevidence.ReadResult, error) {
	return statusevidence.ReadResult{}, errors.New("pending worker reports have no ready evidence to read")
}

type runtimeCatalogGate struct {
	entered chan struct{}
	release chan struct{}
}

type runtimePoolIAM struct {
	runtimeIAM
	catalogGate *atomic.Pointer[runtimeCatalogGate]
}

func (a runtimePoolIAM) Check(ctx context.Context, req *iamv1.CheckRequest) (*iamv1.CheckResponse, error) {
	if req.GetConsistency() == iamv1.CheckRequest_HIGHER_CONSISTENCY && req.GetSubjectId() == "service_account:runtime-caller" {
		switch req.GetObject() {
		case "project:" + runtimeProject:
			if req.GetRelation() == "viewer" {
				return &iamv1.CheckResponse{Allowed: true}, nil
			}
		case "iori_application:" + runtimeApp:
			if req.GetRelation() == "v_readapplication" {
				if gate := a.catalogGate.Load(); gate != nil {
					gate.entered <- struct{}{}
					select {
					case <-gate.release:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
				return &iamv1.CheckResponse{Allowed: true}, nil
			}
		case "iori_environment:" + runtimeEnv:
			switch req.GetRelation() {
			case "v_assigncontroller", "v_reportassignmentbarrier", "v_reportstatus":
				return &iamv1.CheckResponse{Allowed: true}, nil
			}
		}
	}
	return a.runtimeIAM.Check(ctx, req)
}

type runtimePoolWAL struct {
	runtimeWAL
	observed           atomic.Int64
	opened             atomic.Int64
	confirmed          atomic.Int64
	refuseConfirmation atomic.Bool
}

func (w *runtimePoolWAL) ReadWALReadiness(ctx context.Context, boundary store.WALBoundary) (error, error) {
	w.observed.Add(1)
	if w.refuseConfirmation.Load() {
		return nil, store.ErrWALAuthorityUnavailable
	}
	return w.runtimeWAL.ReadWALReadiness(ctx, boundary)
}

func (w *runtimePoolWAL) Open(ctx context.Context, primary store.Primary) (store.WALApproval, error) {
	w.opened.Add(1)
	return w.runtimeWAL.Open(ctx, primary)
}

func (w *runtimePoolWAL) Confirm(_ context.Context, approval store.WALApproval, boundary store.WALBoundary) error {
	if w.refuseConfirmation.Load() {
		return errors.New("WAL authority fenced the sample")
	}
	if approval.Primary != boundary.Primary || boundary.Primary.NodeName != "iori-dl01" || boundary.InsertLSN == "" {
		return errors.New("invalid PostgreSQL WAL sample")
	}
	w.confirmed.Add(1)
	return nil
}

func runtimePoolBarrier(t *testing.T, key ed25519.PrivateKey, generation, revision int64) *ioriv1.ReportAssignmentBarrierRequest {
	t.Helper()
	target := store.FenceTarget{Kind: "workloads", TargetID: poolFenceOwner}
	_, digest, ok := store.CanonicalFenceTargets([]store.FenceTarget{target})
	if !ok {
		t.Fatal("invalid runtime test target")
	}
	observed := time.Now().UTC().Truncate(time.Millisecond)
	const evidenceRef = "runtime-workload-fence"
	claims := map[string]any{
		"sv": 1, "iss": poolFenceOwner, "aud": poolFenceAudience, "jti": uuid.NewString(),
		"iat": observed.Unix(), "exp": observed.Add(time.Minute).Unix(),
		"address":              fenceproof.Address{AccountID: runtimeAccount, ProjectID: runtimeProject, ApplicationID: runtimeApp, EnvironmentID: runtimeEnv},
		"assignmentGeneration": strconv.FormatInt(generation, 10), "desiredRevision": strconv.FormatInt(revision, 10),
		"protectedTargetsDigest": digest, "target": target, "mechanism": poolFenceMechanism,
		"evidenceRef": evidenceRef, "observedAt": observed.Format(time.RFC3339Nano),
	}
	attestation, err := runtimeVaultJWS("Ed25519", poolFenceKeyID, fenceproof.Type, claims, func(input []byte) ([]byte, error) {
		return ed25519.Sign(key, input), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return &ioriv1.ReportAssignmentBarrierRequest{
		EnvironmentId: runtimeEnv,
		Barrier: &ioriv1.BarrierRequest{
			AssignmentGeneration: generation, DesiredRevision: proto.Int64(revision),
			ObservedAt: timestamppb.New(observed), ProtectedTargetsDigest: digest,
			Proofs: []*ioriv1.FenceProof{{
				Target:    &ioriv1.FenceTarget{Kind: target.Kind, TargetId: target.TargetID},
				Mechanism: poolFenceMechanism, EvidenceRef: evidenceRef, Attestation: attestation,
			}},
		},
	}
}

func startRuntimePoolFixture(t *testing.T, database *pgxpool.Config, catalogGate *atomic.Pointer[runtimeCatalogGate]) (*Runtime, [3]string, *http.Client,
	ioriv1.InternalControllerServiceClient, string, string, ed25519.PrivateKey, *runtimePoolWAL,
) {
	t.Helper()
	serverCert := newRuntimeCert(t, x509.ExtKeyUsageServerAuth, "")
	clientCert := newRuntimeCert(t, x509.ExtKeyUsageClientAuth, runtimeController)
	serverRoots, clientRoots := runtimeRoots(serverCert), runtimeRoots(clientCert)
	peerTLS := &tls.Config{RootCAs: serverRoots, Certificates: []tls.Certificate{clientCert}, MinVersion: tls.VersionTLS12}
	serveTLS := &tls.Config{
		Certificates: []tls.Certificate{serverCert}, ClientCAs: clientRoots,
		ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12,
	}
	publicToken := runtimeToken(t, runtimePublic)
	privateToken := runtimeToken(t, runtimePrivate)
	introspection := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/internal/tokens/introspect" || r.ParseForm() != nil {
			http.NotFound(w, r)
			return
		}
		token := r.PostForm.Get("token")
		_ = json.NewEncoder(w).Encode(map[string]bool{"active": token == publicToken || token == privateToken})
	}))
	introspection.TLS = serveTLS.Clone()
	introspection.StartTLS()
	t.Cleanup(introspection.Close)
	iamListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	iam := grpc.NewServer(grpc.Creds(credentials.NewTLS(serveTLS)))
	iamv1.RegisterInternalIAMServiceServer(iam, runtimePoolIAM{catalogGate: catalogGate})
	go func() { _ = iam.Serve(iamListener) }()
	t.Cleanup(iam.Stop)

	admission := access.KanameConfig{
		Issuer: runtimeIssuer, Audience: runtimePublic, IAMAddress: iamListener.Addr().String(),
		IntrospectionURL: introspection.URL + "/internal/tokens/introspect", TLSConfig: peerTLS,
		ServiceAccountClients: map[string]string{"runtime-key": "runtime-caller"}, Timeout: time.Second,
	}
	private := admission
	private.Audience = runtimePrivate
	ports := runtimePorts(t)
	preconditions, cursors, vaultKeys, policy, _ := runtimeKeys(t)
	fencePublic, fencePrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fence, err := fenceproof.NewVerifier(poolFenceAudience, []fenceproof.TrustedKey{{
		Issuer: poolFenceOwner, KeyID: poolFenceKeyID, PublicKey: fencePublic,
		Scopes: []fenceproof.Scope{{Kind: "workloads", TargetID: poolFenceOwner, Mechanism: poolFenceMechanism}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	var revoked atomic.Bool
	references := newRuntimeReferences(t, &revoked)
	vault := newRuntimeVault(t, database, policy, references.owners.InstallationID, publicToken, &revoked)
	cfg := Config{
		Database: database, PublicKaname: admission, PrivateKaname: private, Controllers: runtimeProfiles{},
		Preconditions: preconditions, Cursors: cursors, VaultKeys: vaultKeys, Registration: policy, AssignmentProof: fence,
		ReferenceOwners: references.owners, Vault: vault.config,
		Listeners: apiserver.Config{
			PublicAddress: ports[0], PrivateAddress: ports[1], OpsAddress: ports[2], ControllerRoots: clientRoots,
			PublicCertificate: serverCert, PrivateCertificate: serverCert, ShutdownTimeout: 2 * time.Second,
		},
	}
	owners, wal := runtimePoolOwners{}, new(runtimePoolWAL)
	api, err := New(t.Context(), cfg, Authorities{
		WAL: wal, Registration: owners, Reservations: owners, RegistrationFacts: owners,
		VaultRegistration: vault, Manifests: owners, Assignments: owners,
		StatusEvidence: owners, Vault: VaultAuthorities{Model: vault, Roles: vault.roleOwner, Exchange: vault},
	})
	if err != nil {
		t.Fatal(err)
	}
	run, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- api.Run(run)
		close(done)
	}()
	t.Cleanup(func() {
		stop()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("API runtime failed: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Error("API runtime did not stop")
		}
		if err := api.Close(); err != nil {
			t.Errorf("close API runtime: %v", err)
		}
	})
	waitRuntime(t, done, ports[2])
	public := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: serverRoots}}, Timeout: 5 * time.Second}
	t.Cleanup(public.CloseIdleConnections)
	peer, err := grpc.NewClient(ports[1], grpc.WithTransportCredentials(credentials.NewTLS(peerTLS)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = peer.Close() })
	return api, ports, public, ioriv1.NewInternalControllerServiceClient(peer), publicToken, privateToken, fencePrivate, wal
}

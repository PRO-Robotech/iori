// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadplans

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gowebpki/jcs"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// The isolated database fixture has no WAL observer. Exercise its exact
// grants here, before running the same journal operations as the installed store.
func openFixtureJobPostgresStore(ctx context.Context, config *pgxpool.Config, authority store.WALAuthority) (*JobPostgresStore, error) {
	return openJobPostgresStore(ctx, config, authority, func(ctx context.Context, conn *pgx.Conn) error {
		return store.CheckJobPlanWriterGrants(ctx, conn)
	})
}

func TestApprovedJobPlanPostgres(t *testing.T) {
	admin, jobConfig, workloadConfig := jobPlanStoreFixture(t)
	wal := &planFixtureAuthority{}
	open := func() *JobPostgresStore {
		t.Helper()
		repo, err := openFixtureJobPostgresStore(t.Context(), jobConfig, wal)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(repo.Close)
		return repo
	}
	writer, reader := open(), open()
	record := jobPlanFixture(t, "initial")
	var original ApprovedJobPlan

	t.Run("same canonical approval preserves its timestamp", func(t *testing.T) {
		if found, err := reader.FindApprovedJobPlan(t.Context(), record.Selection); found != nil || err != nil || wal.confirms.Load() != 1 {
			t.Fatalf("absent selection requires WAL confirmation: %+v, %v", found, err)
		}
		var err error
		record.ApprovedAt, record.ReadAt = time.Unix(1, 0), time.Unix(1, 0)
		original, err = writer.PutApprovedJobPlan(t.Context(), record)
		if err != nil || original.ApprovedAt.Equal(record.ApprovedAt) || !sameJobPlan(original, record) {
			t.Fatalf("initial approval did not preserve the exact intent and server time: %v", err)
		}
		retry := record
		retry.Plan.PodTemplate = append([]byte(" \n"), record.Plan.PodTemplate...)
		retry.DeliveryProfile = append([]byte(" \n"), record.DeliveryProfile...)
		got, err := reader.PutApprovedJobPlan(t.Context(), retry)
		assertJobPlan(t, &got, err, original)
		gotRead, err := writer.FindApprovedJobPlan(t.Context(), record.Selection)
		assertJobPlan(t, gotRead, err, original)
	})

	t.Run("all run coordinates are exact", func(t *testing.T) {
		for name, mutate := range map[string]func(*JobPlanSelection){
			"installation": func(s *JobPlanSelection) { s.Gate.Scope.InstallationID = "other-install" },
			"account":      func(s *JobPlanSelection) { s.Gate.Scope.Address.AccountID = "other-account" },
			"project":      func(s *JobPlanSelection) { s.Gate.Scope.Address.ProjectID = "other-project" },
			"application":  func(s *JobPlanSelection) { s.Gate.Scope.Address.ApplicationID = "iap-00000000000000012" },
			"environment":  func(s *JobPlanSelection) { s.Gate.Scope.Address.EnvironmentID = "ien-00000000000000022" },
			"owner":        func(s *JobPlanSelection) { s.Gate.Scope.OwnerID = "other-owner" },
			"target":       func(s *JobPlanSelection) { s.Gate.Scope.TargetID = "other-job-target" },
			"controller":   func(s *JobPlanSelection) { s.Gate.ControllerID = "other-controller" },
			"generation":   func(s *JobPlanSelection) { s.Gate.Pair.Generation++ },
			"revision":     func(s *JobPlanSelection) { s.Gate.Pair.Revision++ },
			"inventory":    func(s *JobPlanSelection) { s.Gate.Pair.TargetsDigest = planDigest("e") },
			"component":    func(s *JobPlanSelection) { s.Key.ComponentID = "other-component" },
			"run key":      func(s *JobPlanSelection) { s.Key.RunKey = "other-run" },
		} {
			s := record.Selection
			mutate(&s)
			s.Key.InstallationID, s.Key.Address = s.Gate.Scope.InstallationID, s.Gate.Scope.Address
			if found, err := reader.FindApprovedJobPlan(t.Context(), s); err != nil || found != nil {
				t.Errorf("different %s returned %+v, %v", name, found, err)
			}
		}
	})

	t.Run("contradictory inputs are denied before WAL", func(t *testing.T) {
		for name, mutate := range map[string]func(*ApprovedJobPlan){
			"foreign installation on key": func(p *ApprovedJobPlan) { p.Selection.Key.InstallationID = "other-install" },
			"foreign address on key":      func(p *ApprovedJobPlan) { p.Selection.Key.Address.ProjectID = "other-project" },
			"closed gate":                 func(p *ApprovedJobPlan) { p.Selection.Gate.Open = false },
			"wrong native name":           func(p *ApprovedJobPlan) { p.Plan.Slot.Name = "other-name" },
			"wrong native namespace":      func(p *ApprovedJobPlan) { p.Plan.Slot.Namespace = "other-account" },
			"wrong manifest":              func(p *ApprovedJobPlan) { p.ManifestDigest = planDigest("e") },
			"wrong pre-default digest":    func(p *ApprovedJobPlan) { p.ChangeDigest = planDigest("e") },
			"wrong template generation":   func(p *ApprovedJobPlan) { p.Selection.Gate.Pair.Generation++ },
			"wrong template revision":     func(p *ApprovedJobPlan) { p.Selection.Gate.Pair.Revision++ },
			"missing private profile":     func(p *ApprovedJobPlan) { p.DeliveryProfile = nil },
			"wrong profile material": func(p *ApprovedJobPlan) {
				p.DeliveryProfile = bytes.ReplaceAll(p.DeliveryProfile, []byte(planDigest("5")), []byte(planDigest("e")))
			},
			"null profile bindings": func(p *ApprovedJobPlan) {
				p.DeliveryProfile = bytes.ReplaceAll(p.DeliveryProfile, []byte(`"bindings":[]`), []byte(`"bindings":null`))
			},
		} {
			candidate := record
			mutate(&candidate)
			before := wal.confirms.Load()
			if saved, err := writer.PutApprovedJobPlan(t.Context(), candidate); !errors.Is(err, jobledger.ErrInvalid) ||
				len(saved.Plan.PodTemplate) != 0 || wal.confirms.Load() != before {
				t.Errorf("invalid %s reached approval: %+v, %v", name, saved.Selection, err)
			}
		}
	})

	t.Run("different immutable payload conflicts", func(t *testing.T) {
		for name, change := range map[string]func(*ApprovedJobPlan){
			"definition":     func(p *ApprovedJobPlan) { p.DefinitionDigest = planDigest("e") },
			"snapshot":       func(p *ApprovedJobPlan) { p.SnapshotDigest = planDigest("e") },
			"declared image": func(p *ApprovedJobPlan) { p.Plan.ImageDigest = planDigest("e") },
			"placement": func(p *ApprovedJobPlan) {
				p.Plan.Slot.NamespaceUID = "other-uid"
				p.DeliveryProfile = bytes.ReplaceAll(p.DeliveryProfile, []byte(`"namespace-uid"`), []byte(`"other-uid"`))
			},
			"private ACL": func(p *ApprovedJobPlan) {
				p.DeliveryProfile = bytes.ReplaceAll(p.DeliveryProfile, []byte(planDigest("9")), []byte(planDigest("e")))
			},
		} {
			candidate := record
			change(&candidate)
			before := wal.confirms.Load()
			if saved, err := writer.PutApprovedJobPlan(t.Context(), candidate); !errors.Is(err, ErrJobPlanConflict) ||
				!errors.Is(err, jobledger.ErrConflict) || len(saved.Plan.PodTemplate) != 0 || wal.confirms.Load() != before+1 {
				t.Errorf("changed %s lacked a WAL-confirmed conflict: %v", name, err)
			}
		}
		got, err := reader.FindApprovedJobPlan(t.Context(), record.Selection)
		assertJobPlan(t, got, err, original)
	})

	t.Run("template-only approvals are retained and new private profiles are required", func(t *testing.T) {
		legacy := record.Selection
		legacy.Key.RunKey = "old-template-only"
		const copyWithoutProfile = `INSERT INTO iori_job_plan.approved_plans
			(installation_id, account_id, project_id, application_id, environment_id, owner_id, target_id,
			 controller_id, assignment_generation, spec_revision, protected_targets_digest, component_id, run_key,
			 definition_digest, snapshot_digest, change_digest, image_digest, manifest_digest, cluster_id, namespace_uid, job_name, pod_template)
			SELECT installation_id, account_id, project_id, application_id, environment_id, owner_id, target_id,
			 controller_id, assignment_generation, spec_revision, protected_targets_digest, component_id, $1,
			 definition_digest, snapshot_digest, change_digest, image_digest, manifest_digest, cluster_id, namespace_uid, $2, pod_template
			FROM iori_job_plan.approved_plans WHERE run_key = $3`
		args := []any{legacy.Key.RunKey, jobledger.JobName(legacy.Key), record.Selection.Key.RunKey}
		if _, err := writer.pool.Exec(t.Context(), copyWithoutProfile, args...); postgresCode(err) != "23502" {
			t.Fatalf("new SQL insert without private profile = %v", err)
		}
		// The fixture imports a row written before the private profile existed.
		// Re-enable the real guard before exposing the imported row to the reader.
		tx, err := admin.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(t.Context())
		for _, sql := range []string{
			`ALTER TABLE iori_job_plan.approved_plans DISABLE TRIGGER guard_approval`,
			copyWithoutProfile,
			`ALTER TABLE iori_job_plan.approved_plans ENABLE ALWAYS TRIGGER guard_approval`,
		} {
			var sqlArgs []any
			if sql == copyWithoutProfile {
				sqlArgs = args
			}
			if _, err := tx.Exec(t.Context(), sql, sqlArgs...); err != nil {
				t.Fatal(err)
			}
		}
		if err := tx.Commit(t.Context()); err != nil {
			t.Fatal(err)
		}
		found, err := reader.FindApprovedJobPlan(t.Context(), legacy)
		if err != nil || found == nil || !bytes.Equal(found.Plan.PodTemplate, record.Plan.PodTemplate) || found.DeliveryProfile != nil {
			t.Fatalf("could not retain the old template without private profile: %v", err)
		}
		if _, _, err := found.DecodeDeliveryProfile(); !errors.Is(err, jobledger.ErrDenied) {
			t.Fatalf("old template could authorize delivery: %v", err)
		}
		updated := *found
		updated.DeliveryProfile = record.DeliveryProfile
		if _, err := writer.PutApprovedJobPlan(t.Context(), updated); !errors.Is(err, ErrJobPlanConflict) {
			t.Fatalf("appending to a sealed template-only row = %v", err)
		}
	})

	t.Run("lost WAL acknowledgement closes every result and permits exact recovery", func(t *testing.T) {
		uncertain := jobPlanFixture(t, "uncertain")
		wal.rejectConfirmation.Store(true)
		defer wal.rejectConfirmation.Store(false)
		if saved, err := writer.PutApprovedJobPlan(t.Context(), uncertain); !errors.Is(err, jobledger.ErrUnavailable) || len(saved.Plan.PodTemplate) != 0 {
			t.Fatalf("unconfirmed write exposed an approval: %v", err)
		}
		conflict := record
		conflict.DefinitionDigest = planDigest("e")
		if saved, err := writer.PutApprovedJobPlan(t.Context(), conflict); !errors.Is(err, jobledger.ErrUnavailable) || len(saved.Plan.PodTemplate) != 0 {
			t.Fatalf("unconfirmed write exposed a conflict: %v", err)
		}
		absent := jobPlanFixture(t, "absent")
		for _, s := range []JobPlanSelection{record.Selection, absent.Selection, uncertain.Selection} {
			if got, err := reader.FindApprovedJobPlan(t.Context(), s); got != nil || !errors.Is(err, jobledger.ErrUnavailable) {
				t.Fatalf("unconfirmed read exposed a result: %v", err)
			}
		}
		wal.rejectConfirmation.Store(false)
		before, err := reader.FindApprovedJobPlan(t.Context(), uncertain.Selection)
		if err != nil || before == nil || !sameJobPlan(*before, uncertain) {
			t.Fatalf("committed approval could not be recovered: %v", err)
		}
		replayed, err := writer.PutApprovedJobPlan(t.Context(), uncertain)
		assertJobPlan(t, &replayed, err, *before)
	})

	t.Run("concurrent approvals serialize at the exact run", func(t *testing.T) {
		first := jobPlanFixture(t, "contended")
		second := first
		second.DefinitionDigest = planDigest("e")
		type result struct {
			plan ApprovedJobPlan
			err  error
		}
		start := make(chan struct{})
		results := make(chan result, 2)
		for _, candidate := range []ApprovedJobPlan{first, second} {
			go func() {
				<-start
				saved, err := writer.PutApprovedJobPlan(t.Context(), candidate)
				results <- result{plan: saved, err: err}
			}()
		}
		close(start)
		retained, refused := <-results, <-results
		if retained.err != nil {
			retained, refused = refused, retained
		}
		if retained.err != nil || !errors.Is(refused.err, ErrJobPlanConflict) || len(refused.plan.Plan.PodTemplate) != 0 {
			t.Fatalf("concurrent approvals returned %v and %v", retained.err, refused.err)
		}
		saved, err := reader.FindApprovedJobPlan(t.Context(), first.Selection)
		assertJobPlan(t, saved, err, retained.plan)
	})

	t.Run("runtime role and immutable relation survive startup checks", func(t *testing.T) {
		if _, err := writer.pool.Exec(t.Context(), `DELETE FROM iori_job_plan.approved_plans`); postgresCode(err) != "42501" {
			t.Fatalf("Job plan runtime was not denied DELETE: %v", err)
		}
		if _, err := admin.Exec(t.Context(), `UPDATE iori_job_plan.approved_plans SET definition_digest = definition_digest`); postgresCode(err) != "23514" {
			t.Fatalf("an administrator could replace the stored approval through the data path: %v", err)
		}
		if candidate, err := openFixtureJobPostgresStore(t.Context(), workloadConfig, wal); candidate != nil || !errors.Is(err, jobledger.ErrUnavailable) {
			if candidate != nil {
				candidate.Close()
			}
			t.Fatalf("Deployment plan login was admitted to the Job store: %v", err)
		}
		if candidate, err := OpenPostgresStore(t.Context(), jobConfig, wal); candidate != nil || !errors.Is(err, errPlanStore) {
			if candidate != nil {
				candidate.Close()
			}
			t.Fatalf("Job plan login was admitted to Deployment storage: %v", err)
		}
		mustDeny := func() {
			t.Helper()
			if candidate, err := openFixtureJobPostgresStore(t.Context(), jobConfig, wal); candidate != nil || !errors.Is(err, jobledger.ErrUnavailable) {
				if candidate != nil {
					candidate.Close()
				}
				t.Fatalf("unsafe Job plan configuration admitted: %v", err)
			}
		}
		execFixtureSQL(t, admin, `GRANT UPDATE (definition_digest) ON iori_job_plan.approved_plans TO iori_job_plan_runtime`)
		mustDeny()
		execFixtureSQL(t, admin, `REVOKE UPDATE (definition_digest) ON iori_job_plan.approved_plans FROM iori_job_plan_runtime`)
		execFixtureSQL(t, admin, `ALTER TABLE iori_job_plan.approved_plans DISABLE TRIGGER guard_approval`)
		mustDeny()
		execFixtureSQL(t, admin, `ALTER TABLE iori_job_plan.approved_plans ENABLE ALWAYS TRIGGER guard_approval`)
		for _, relation := range []string{"approved_plans", "migration_approvals"} {
			execFixtureSQL(t, admin, `ALTER TABLE iori_job_plan.`+relation+` DISABLE TRIGGER guard_migration_approval`)
			mustDeny()
			execFixtureSQL(t, admin, `ALTER TABLE iori_job_plan.`+relation+` ENABLE ALWAYS TRIGGER guard_migration_approval`)
		}
		execFixtureSQL(t, admin, `GRANT UPDATE (receipt) ON iori_job_plan.migration_approvals TO iori_job_plan_runtime`)
		mustDeny()
		execFixtureSQL(t, admin, `REVOKE UPDATE (receipt) ON iori_job_plan.migration_approvals FROM iori_job_plan_runtime`)
		open()
	})

	t.Run("write and confirmed absence flush the captured prefix", func(t *testing.T) {
		config := jobConfig.Copy()
		config.MaxConns = 1
		probe := &jobPlanWALProbe{admin: admin}
		config.ConnConfig.Tracer = probe
		plans, err := openFixtureJobPostgresStore(t.Context(), config, probe)
		if err != nil {
			t.Fatal(err)
		}
		defer plans.Close()

		probe.arm()
		plan := jobPlanFixture(t, "flush-write")
		stored, err := plans.PutApprovedJobPlan(t.Context(), plan)
		probe.check(t)
		if err != nil || !sameJobPlan(stored, plan) {
			t.Fatalf("write after local flush and remote confirmation returned %v", err)
		}

		probe.arm()
		missing := jobPlanFixture(t, "flush-absent")
		got, err := plans.FindApprovedJobPlan(t.Context(), missing.Selection)
		probe.check(t)
		if err != nil || got != nil {
			t.Fatalf("confirmed absence after local flush returned %v", err)
		}
	})
}

type jobPlanWALProbe struct {
	planFixtureAuthority
	admin                          *pgxpool.Pool
	armed                          bool
	injected, flushLSN, confirmed  string
	err                            error
	commitPID, samplePID, flushPID uint32
}

func (p *jobPlanWALProbe) arm() {
	p.armed, p.err = true, nil
	p.injected, p.flushLSN, p.confirmed = "", "", ""
	p.commitPID, p.samplePID, p.flushPID = 0, 0, 0
}

func (p *jobPlanWALProbe) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if p.injected != "" && p.confirmed == "" {
		if strings.Contains(data.SQL, "pg_catalog.pg_current_wal_insert_lsn()") && strings.Contains(data.SQL, "pg_catalog.pg_current_wal_flush_lsn()") {
			p.samplePID = conn.PgConn().PID()
		}
		if strings.Contains(data.SQL, "'iori.wal_confirm'") {
			p.flushPID = conn.PgConn().PID()
			p.flushLSN, _ = data.Args[0].(string)
		}
	}
	return ctx
}

func (p *jobPlanWALProbe) TraceQueryEnd(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryEndData) {
	if !p.armed || data.Err != nil || data.CommandTag.String() != "COMMIT" {
		return
	}
	p.armed = false
	p.commitPID = conn.PgConn().PID()
	// Add WAL on another session before the plan transaction samples its boundary.
	p.err = p.admin.QueryRow(ctx, `SELECT pg_catalog.pg_logical_emit_message(false, 'iori.job_plan.fixture', ''::bytea, false)::text`).Scan(&p.injected)
}

func (p *jobPlanWALProbe) Confirm(ctx context.Context, approval store.WALApproval, boundary store.WALBoundary) error {
	p.confirmed = boundary.InsertLSN
	if p.err != nil || p.injected == "" {
		return errors.New("independent WAL tail was not inserted")
	}
	var flushed bool
	err := p.admin.QueryRow(ctx, `SELECT $1::text::pg_lsn >= $2::text::pg_lsn
		AND pg_catalog.pg_current_wal_flush_lsn() >= $1::text::pg_lsn`, p.confirmed, p.injected).Scan(&flushed)
	if err != nil || !flushed {
		return errors.New("confirmation received a boundary that did not cover locally flushed WAL")
	}
	return p.planFixtureAuthority.Confirm(ctx, approval, boundary)
}

func (p *jobPlanWALProbe) check(t *testing.T) {
	t.Helper()
	if p.err != nil || p.injected == "" || p.confirmed == "" || p.commitPID == 0 || p.samplePID != p.commitPID ||
		(p.flushPID != 0 && (p.flushPID != p.commitPID || p.flushLSN != p.confirmed)) {
		t.Fatalf("incorrect captured WAL prefix: injected=%q confirmed=%q marker=%q commitPID=%d samplePID=%d flushPID=%d, %v",
			p.injected, p.confirmed, p.flushLSN, p.commitPID, p.samplePID, p.flushPID, p.err)
	}
	t.Logf("captured boundary %s covered injected WAL at %s, marker issued=%t", p.confirmed, p.injected, p.flushPID != 0)
}

func assertJobPlan(t *testing.T, got *ApprovedJobPlan, err error, want ApprovedJobPlan) {
	t.Helper()
	if err != nil || got == nil || !sameJobPlan(*got, want) || got.ApprovedAt != want.ApprovedAt ||
		got.ReadAt.Before(got.ApprovedAt) || got.ReadAt.Location() != time.UTC {
		t.Fatalf("Job plan receipt changed: %+v, %v", got, err)
	}
}

func postgresCode(err error) string {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		return pg.Code
	}
	return ""
}

func jobPlanFixture(t *testing.T, runKey string) ApprovedJobPlan {
	t.Helper()
	return jobPlanFixtureAt(t, runKey, 5, 9)
}

func jobPlanFixtureAt(t *testing.T, runKey string, generation, revision int64) ApprovedJobPlan {
	t.Helper()
	address := store.Address{AccountID: "account", ProjectID: "project",
		ApplicationID: "iap-00000000000000011", EnvironmentID: "ien-00000000000000021"}
	scope := jobledger.Scope{InstallationID: "installation", OwnerID: "jobs-owner", TargetID: "jobs-target", Address: address}
	pair := jobledger.Pair{Generation: generation, Revision: revision, TargetsDigest: planDigest("1")}
	key := jobledger.Key{InstallationID: scope.InstallationID, Address: address, ComponentID: "once", RunKey: runKey}
	manifest := planDigest("2")
	annotations := map[string]string{
		launchadmission.ProfileAnnotation: "profile", launchadmission.ProfileDigestAnnotation: planDigest("3"),
		launchadmission.LaunchPlanAnnotation: planDigest("4"), launchadmission.GenerationAnnotation: strconv.FormatInt(pair.Generation, 10),
		launchadmission.RevisionAnnotation: strconv.FormatInt(pair.Revision, 10), workloaddelivery.ModeAnnotation: workloaddelivery.ModeKanameJWT,
		workloaddelivery.ConfigMapAnnotation: "delivery.9", workloaddelivery.MaterialDigestAnnotation: planDigest("5"),
		workloaddelivery.SubjectAudienceAnnotation: "urn:iori:job-profile", workloaddelivery.FederationAudienceAnnotation: "https://kaname.test",
		workloaddelivery.DurableJobPrepareAnnotation: workloaddelivery.DurableJobPrepareProfile,
	}
	raw, err := json.Marshal(map[string]any{
		"metadata": map[string]any{"annotations": annotations},
		"spec": map[string]any{
			"automountServiceAccountToken": false, "serviceAccountName": address.ApplicationID, "restartPolicy": "Never",
			"containers": []any{map[string]any{
				"name": "app", "image": "registry.test/team/app@" + manifest, "command": []string{"/opt/iori-launch-bin/iori-launch"},
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := jcs.Transform(raw)
	if err != nil || !bytes.Equal(raw, canonical) {
		t.Fatalf("fixture Job template must be canonical: %v", err)
	}
	profile, err := json.Marshal(map[string]any{
		"profileId": "profile", "profileDigest": planDigest("3"), "launchPlanDigest": planDigest("4"),
		"clusterId": "cluster", "namespaceUid": "namespace-uid", "serviceAccountUid": "service-account-uid",
		"aclDigest": planDigest("9"), "vaultAudience": "https://vault.test", "bindings": []any{}, "render": []any{},
		"directDelivery": map[string]string{"configMap": "delivery.9", "materialDigest": planDigest("5"),
			"subjectTokenAudience": "urn:iori:job-profile", "federationTokenAudience": "https://kaname.test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return ApprovedJobPlan{
		Selection:        JobPlanSelection{Gate: jobledger.Gate{Scope: scope, Pair: pair, ControllerID: "controller", Open: true}, Key: key},
		DefinitionDigest: planDigest("6"), SnapshotDigest: planDigest("7"), ManifestDigest: manifest,
		ChangeDigest:    fmt.Sprintf("sha256:%x", sha256.Sum256(canonical)),
		DeliveryProfile: profile,
		Plan: jobledger.Plan{ImageDigest: planDigest("8"), PodTemplate: canonical,
			Slot: jobledger.Slot{ClusterID: "cluster", Namespace: address.AccountID, NamespaceUID: "namespace-uid", Name: jobledger.JobName(key)}},
	}
}

func jobPlanStoreFixture(t *testing.T) (*pgxpool.Pool, *pgxpool.Config, *pgxpool.Config) {
	t.Helper()
	admin, workloadConfig := openPlanStoreFixture(t, true)
	const login = "iori_approved_job_plans_login"
	execFixtureSQL(t, admin, "CREATE ROLE "+login+" LOGIN IN ROLE iori_job_plan_runtime")
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := admin.Exec(ctx, "DROP ROLE "+login); err != nil {
			t.Error(err)
		}
	})
	for range 2 {
		for _, name := range []string{"20261207020000_job_plans.sql", "20261220180000_job_migration_approvals.sql"} {
			contract, err := os.ReadFile("../../deploy/postgresql/" + name)
			if err != nil {
				t.Fatal(err)
			}
			execFixtureSQL(t, admin, string(contract), pgx.QueryExecModeSimpleProtocol)
		}
	}
	execFixtureSQL(t, admin, `GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_job_plan_runtime`)
	jobConfig := workloadConfig.Copy()
	jobConfig.ConnConfig.User = login
	return admin, jobConfig, workloadConfig
}

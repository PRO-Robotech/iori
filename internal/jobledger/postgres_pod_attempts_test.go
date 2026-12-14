// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobledger

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const activatePostgresPodAdmission = `INSERT INTO iori_job_ledger.pod_admission_activations
	(activation_id, installation_id, cluster_id, object_namespace, namespace_uid, profile_digest, creator_name, creator_uid)
	VALUES ($1::text::uuid, $2, $3, $4, $5, $6, $7, $8)`

func TestPostgresPodAdmissionRequiresPreregistrationAndKeepsTheFirstCut(t *testing.T) {
	config, admin := postgresPodAdmissionFixture(t)
	wal := new(postgresJobLedgerWAL)
	first, second := openPostgresPodAdmission(t, config, wal), openPostgresPodAdmission(t, config, wal)
	ctx := t.Context()
	old := reservePodAdmissionJob(t, first, "older-pod-attempts")
	profile := postgresJobTestDigest("1")
	activation := uuid.NewString()
	const creator = "system:serviceaccount:kube-system:job-controller"
	const creatorUID = "job-controller-uid"
	slot := old.Ticket.Slot
	activationArgs := []any{activation, old.Ticket.Scope.InstallationID, slot.ClusterID, slot.Namespace, slot.NamespaceUID,
		profile, creator, creatorUID}
	if _, err := first.pool.Exec(ctx, activatePostgresPodAdmission, activationArgs...); err == nil {
		t.Fatal("runtime SQL role installed its own activation")
	}
	withoutCreatorUID := append([]any{}, activationArgs[:len(activationArgs)-1]...)
	if _, err := admin.Exec(ctx, activatePostgresPodAdmission, append(withoutCreatorUID, "")...); err == nil {
		t.Fatal("activation accepted an empty creator UID")
	}
	if _, err := admin.Exec(ctx, activatePostgresPodAdmission, activationArgs...); err != nil {
		t.Fatalf("install verified Pod admission profile: %v", err)
	}
	if err := first.CheckPodAdmissionActivation(ctx, old.Ticket.Scope, slot, activation, profile); err != nil {
		t.Fatalf("active coverage was not confirmed: %v", err)
	}
	foreignSlot := slot
	foreignSlot.NamespaceUID = "replaced-namespace"
	if err := first.CheckPodAdmissionActivation(ctx, old.Ticket.Scope, foreignSlot, activation, profile); !errors.Is(err, ErrDenied) {
		t.Fatalf("another namespace reused coverage: %v", err)
	}
	old.ActivationID, old.ProfileDigest = activation, profile
	resolvePodAdmissionJob(t, first, old)
	if cut, err := first.ClosePodAdmission(ctx, old.Ticket.openGate(), old); !cut.ClosedAt.IsZero() || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("old in-flight reservation obtained a cut: %+v, %v", cut, err)
	}

	current := reservePodAdmissionJob(t, first, "current-pod-attempts")
	current.ActivationID, current.ProfileDigest = activation, profile
	a := PodAttemptCandidate{PodUID: uuid.NewString(), PodName: "protected-pod-a", AdmissionUID: uuid.NewString(),
		ShapeDigest: postgresJobTestDigest("2"), CreatorName: creator, CreatorUID: creatorUID}
	if err := first.RegisterPodAttempt(ctx, current, a); !errors.Is(err, ErrDenied) {
		t.Fatalf("registration without observed physical Job: %v", err)
	}
	resolvePodAdmissionJob(t, first, current)

	wrong := current
	wrong.JobUID = uuid.NewString()
	if err := first.RegisterPodAttempt(ctx, wrong, a); !errors.Is(err, ErrDenied) {
		t.Fatalf("registration for another Job UID: %v", err)
	}
	wrong = current
	wrong.Ticket.Slot.NamespaceUID = "foreign-namespace-uid"
	if err := first.RegisterPodAttempt(ctx, wrong, a); !errors.Is(err, ErrDenied) {
		t.Fatalf("registration for another namespace lifetime: %v", err)
	}
	anonymousCreator := a
	anonymousCreator.CreatorUID = ""
	if err := first.RegisterPodAttempt(ctx, current, anonymousCreator); !errors.Is(err, ErrInvalid) {
		t.Fatalf("registration without pinned creator UID: %v", err)
	}
	wal.reject.Store(true)
	if err := first.RegisterPodAttempt(ctx, current, a); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unconfirmed candidate granted an admission: %v", err)
	}
	wal.reject.Store(false)
	if err := second.RegisterPodAttempt(ctx, current, a); err != nil {
		t.Fatalf("exact admission retry: %v", err)
	}
	conflict := a
	conflict.ShapeDigest = postgresJobTestDigest("3")
	if err := second.RegisterPodAttempt(ctx, current, conflict); !errors.Is(err, ErrConflict) {
		t.Fatalf("another shape reused the Pod UID: %v", err)
	}
	conflict = a
	conflict.PodUID = uuid.NewString()
	if err := second.RegisterPodAttempt(ctx, current, conflict); !errors.Is(err, ErrConflict) {
		t.Fatalf("another Pod UID reused the AdmissionReview UID: %v", err)
	}

	// The close and second registration may win in either order. The cut
	// must include every registration that won and cannot accept a late one.
	b := a
	b.PodUID, b.AdmissionUID = uuid.NewString(), uuid.NewString()
	start, result := make(chan struct{}), make(chan error, 1)
	go func() {
		<-start
		result <- second.RegisterPodAttempt(ctx, current, b)
	}()
	close(start)
	cut, err := first.ClosePodAdmission(ctx, current.Ticket.openGate(), current)
	appendErr := <-result
	if err != nil || cut.Job != current || cut.PreregisteredAt.IsZero() || cut.ClosedAt.Before(cut.PreregisteredAt) {
		t.Fatalf("cut = %+v, %v", cut, err)
	}
	want := map[string]PodAttemptCandidate{a.PodUID: a}
	if appendErr == nil {
		want[b.PodUID] = b
	} else if !errors.Is(appendErr, ErrDenied) {
		t.Fatalf("concurrent registration: %v", appendErr)
	}
	if len(cut.Candidates) != len(want) {
		t.Fatalf("cut candidates = %+v, want %+v", cut.Candidates, want)
	}
	for _, candidate := range cut.Candidates {
		if candidate != want[candidate.PodUID] {
			t.Fatalf("cut changed a candidate: %+v", candidate)
		}
	}
	if err := second.RegisterPodAttempt(ctx, current, a); !errors.Is(err, ErrDenied) {
		t.Fatalf("closed cut allowed an identical admission response: %v", err)
	}
	if got, err := second.ClosePodAdmission(ctx, current.Ticket.openGate(), current); err != nil || !reflect.DeepEqual(got, cut) {
		t.Fatalf("repeat close = %+v, %v, want %+v", got, err, cut)
	}

	uncertain := reservePodAdmissionJob(t, first, "unconfirmed-pod-cut")
	uncertain.ActivationID, uncertain.ProfileDigest = activation, profile
	resolvePodAdmissionJob(t, first, uncertain)
	wal.reject.Store(true)
	if got, err := first.ClosePodAdmission(ctx, uncertain.Ticket.openGate(), uncertain); !got.ClosedAt.IsZero() || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unconfirmed close returned evidence: %+v, %v", got, err)
	}
	wal.reject.Store(false)
	conflict.PodUID, conflict.AdmissionUID = uuid.NewString(), uuid.NewString()
	if err := second.RegisterPodAttempt(ctx, uncertain, conflict); !errors.Is(err, ErrDenied) {
		t.Fatalf("registration after the first close acknowledgement was lost: %v", err)
	}
	if got, err := second.ClosePodAdmission(ctx, uncertain.Ticket.openGate(), uncertain); got.ClosedAt.IsZero() || len(got.Candidates) != 0 || err != nil {
		t.Fatalf("recover committed cut: %+v, %v", got, err)
	}

	retiring := reservePodAdmissionJob(t, first, "retiring-pod-attempts")
	retiring.ActivationID, retiring.ProfileDigest = activation, profile
	resolvePodAdmissionJob(t, first, retiring)
	if err := first.RegisterPodAttempt(ctx, retiring, conflict); err != nil {
		t.Fatalf("register before retirement: %v", err)
	}
	retirement := holdPostgresPodAdmissionRetirement(t, admin, activation)
	retry := make(chan error, 1)
	go func() { retry <- second.RegisterPodAttempt(ctx, retiring, conflict) }()
	awaitPostgresJobLock(t, ctx, admin, retirement.Conn().PgConn().PID(), time.Now().Add(10*time.Second))
	if err := retirement.Commit(ctx); err != nil {
		t.Fatalf("commit retirement: %v", err)
	}
	if err := <-retry; !errors.Is(err, ErrUnavailable) && !errors.Is(err, ErrDenied) {
		t.Fatalf("retirement let an in-flight no-write replay authorize admission: %v", err)
	}
	if err := second.RegisterPodAttempt(ctx, retiring, conflict); !errors.Is(err, ErrDenied) {
		t.Fatalf("retired activation allowed repeat admission: %v", err)
	}
	if err := first.CheckPodAdmissionActivation(ctx, old.Ticket.Scope, slot, activation, profile); !errors.Is(err, ErrDenied) {
		t.Fatalf("retired coverage confirmed at startup: %v", err)
	}
	if got, err := first.ClosePodAdmission(ctx, retiring.Ticket.openGate(), retiring); !got.ClosedAt.IsZero() || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a retired activation supplied a first cut: %+v, %v", got, err)
	}
	if got, err := first.ClosePodAdmission(ctx, current.Ticket.openGate(), current); err != nil || !reflect.DeepEqual(got, cut) {
		t.Fatalf("retirement changed the already closed cut: %+v, %v, want %+v", got, err, cut)
	}
}

func TestPostgresPodAdmissionCloseChecksSettlementGateAfterScopeLock(t *testing.T) {
	config, admin := postgresPodAdmissionFixture(t)
	wal := new(postgresJobLedgerWAL)
	first, second := openPostgresPodAdmission(t, config, wal), openPostgresPodAdmission(t, config, wal)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	const suffix = "pod-cut-epoch-race"
	const creator = "system:serviceaccount:kube-system:job-controller"
	const creatorUID = "job-controller-uid"
	profile, activation := postgresJobTestDigest("1"), uuid.NewString()
	_, ticket := postgresJobTestTicket(suffix)
	slot := ticket.Slot
	if _, err := admin.Exec(ctx, activatePostgresPodAdmission, activation, ticket.Scope.InstallationID,
		slot.ClusterID, slot.Namespace, slot.NamespaceUID, profile, creator, creatorUID); err != nil {
		t.Fatal(err)
	}
	job := reservePodAdmissionJob(t, first, suffix)
	job.ActivationID, job.ProfileDigest = activation, profile
	resolvePodAdmissionJob(t, first, job)
	candidate := PodAttemptCandidate{PodUID: uuid.NewString(), PodName: "protected-pod", AdmissionUID: uuid.NewString(),
		ShapeDigest: postgresJobTestDigest("2"), CreatorName: creator, CreatorUID: creatorUID}
	if err := first.RegisterPodAttempt(ctx, job, candidate); err != nil {
		t.Fatalf("register before advancing settlement gate: %v", err)
	}

	gate := job.Ticket.openGate()
	blocker, err := first.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback(context.Background())
	if err := lockPostgresScope(ctx, blocker, gate.Scope); err != nil {
		t.Fatal(err)
	}
	type closeResult struct {
		cut PodAdmissionCut
		err error
	}
	result := make(chan closeResult, 1)
	go func() {
		cut, err := second.ClosePodAdmission(ctx, gate, job)
		result <- closeResult{cut, err}
	}()
	deadline, _ := ctx.Deadline()
	awaitPostgresJobLock(t, ctx, admin, blocker.Conn().PgConn().PID(), deadline)
	next := nextPostgresJobGate(gate)
	next.Open = false
	const closeGate = `UPDATE iori_job_ledger.gates SET generation = $4, targets_digest = $5, controller_id = $6,
		is_open = false, fence_ready_at = NULL, barrier_expires_at = NULL, barrier_digest = NULL
		WHERE ` + gateKeyPredicate
	if _, err := blocker.Exec(ctx, closeGate, append(postgresGateKeyArgs(next.Scope), next.Pair.Generation,
		next.Pair.TargetsDigest, next.ControllerID)...); err != nil {
		t.Fatal(err)
	}
	if err := blocker.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if got := <-result; !errors.Is(got.err, ErrStale) || !got.cut.ClosedAt.IsZero() {
		t.Fatalf("waiting obsolete gate returned a cut: %+v, %v", got.cut, got.err)
	}
	var unsealed bool
	if err := admin.QueryRow(ctx, `SELECT closed_at IS NULL FROM iori_job_ledger.pod_admission_lifetimes WHERE `+
		runKeyPredicate, postgresRunKeyArgs(job.Ticket.Key)...).Scan(&unsealed); err != nil || !unsealed {
		t.Fatalf("obsolete gate sealed the first cut: unsealed=%t, %v", unsealed, err)
	}
	cut, err := second.ClosePodAdmission(ctx, next, job)
	if err != nil || cut.Job != job || cut.ClosedAt.IsZero() || !slices.Equal(cut.Candidates, []PodAttemptCandidate{candidate}) {
		t.Fatalf("closed successor did not make the first cut: %+v, %v", cut, err)
	}
	if got, err := first.ClosePodAdmission(ctx, next, job); err != nil || !reflect.DeepEqual(got, cut) {
		t.Fatalf("closed successor replay = %+v, %v, want %+v", got, err, cut)
	}
}

func TestPostgresPodAdmissionCapacityPreservesExactReplayAndCut(t *testing.T) {
	ctx := t.Context()
	config, admin := postgresPodAdmissionFixture(t)
	wal := new(postgresJobLedgerWAL)
	first, second := openPostgresPodAdmission(t, config, wal), openPostgresPodAdmission(t, config, wal)
	const suffix = "pod-attempt-capacity"
	const creator = "system:serviceaccount:kube-system:job-controller"
	const creatorUID = "job-controller-uid"
	profile, activation := postgresJobTestDigest("1"), uuid.NewString()
	_, ticket := postgresJobTestTicket(suffix)
	slot := ticket.Slot
	if _, err := admin.Exec(ctx, activatePostgresPodAdmission, activation, ticket.Scope.InstallationID,
		slot.ClusterID, slot.Namespace, slot.NamespaceUID, profile, creator, creatorUID); err != nil {
		t.Fatal(err)
	}
	job := reservePodAdmissionJob(t, first, suffix)
	job.ActivationID, job.ProfileDigest = activation, profile
	resolvePodAdmissionJob(t, first, job)

	// Fill the lifetime through its restricted role without a WAL authority
	// round trip for every fixture row. Each row still runs the actual guard.
	const fill = `INSERT INTO iori_job_ledger.pod_attempts (` + runKeyColumns + `,
		activation_id, job_uid, pod_uid, pod_name, admission_uid, shape_digest, creator_name, creator_uid)
		SELECT $1::text, $2::text, $3::text, $4::text, $5::text::uuid, $6::text::uuid,
			pg_catalog.gen_random_uuid(), 'capacity-pod-' || n, pg_catalog.gen_random_uuid(), $7, $8, $9
		FROM pg_catalog.generate_series(1, $10::integer) AS fill(n)`
	shape := postgresJobTestDigest("2")
	args := append(postgresRunKeyArgs(job.Ticket.Key), activation, job.JobUID, shape, creator, creatorUID)
	if tag, err := first.pool.Exec(ctx, fill, append(args, maxPostgresPodAttempts-1)...); err != nil ||
		tag.RowsAffected() != maxPostgresPodAttempts-1 {
		t.Fatalf("fill all but the final position: %v, %v", tag, err)
	}

	type result struct {
		candidate PodAttemptCandidate
		err       error
	}
	start, results := make(chan struct{}), make(chan result, 2)
	for _, ledger := range []*Postgres{first, second} {
		candidate := PodAttemptCandidate{PodUID: uuid.NewString(), PodName: "capacity-final-pod", AdmissionUID: uuid.NewString(),
			ShapeDigest: shape, CreatorName: creator, CreatorUID: creatorUID}
		go func() {
			<-start
			results <- result{candidate, ledger.RegisterPodAttempt(ctx, job, candidate)}
		}()
	}
	close(start)
	winner, rejected := <-results, <-results
	if winner.err != nil {
		winner, rejected = rejected, winner
	}
	var capacityErr *pgconn.PgError
	if winner.err != nil || !errors.Is(rejected.err, ErrUnavailable) ||
		!errors.As(rejected.err, &capacityErr) || capacityErr.ConstraintName != "pod_attempt_number_bounds" {
		t.Fatalf("concurrent final registration: winner %v, rejected %v", winner.err, rejected.err)
	}
	if _, err := first.pool.Exec(ctx, fill, append(args, 1)...); !errors.As(err, &capacityErr) ||
		capacityErr.ConstraintName != "pod_attempt_number_bounds" {
		t.Fatalf("direct runtime INSERT exceeded capacity: %v", err)
	}

	wal.reject.Store(true)
	err := second.RegisterPodAttempt(ctx, job, winner.candidate)
	wal.reject.Store(false)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("duplicate at capacity bypassed WAL confirmation: %v", err)
	}
	if err := second.RegisterPodAttempt(ctx, job, winner.candidate); err != nil {
		t.Fatalf("exact replay at capacity: %v", err)
	}
	conflict := winner.candidate
	conflict.ShapeDigest = postgresJobTestDigest("3")
	if err := second.RegisterPodAttempt(ctx, job, conflict); !errors.Is(err, ErrConflict) {
		t.Fatalf("different shape at capacity: %v", err)
	}
	conflict.PodUID = uuid.NewString()
	if err := second.RegisterPodAttempt(ctx, job, conflict); !errors.Is(err, ErrConflict) {
		t.Fatalf("different Pod UID reusing the admission UID at capacity: %v", err)
	}

	cut, err := first.ClosePodAdmission(ctx, job.Ticket.openGate(), job)
	if err != nil || cut.ClosedAt.IsZero() || len(cut.Candidates) != maxPostgresPodAttempts ||
		!slices.Contains(cut.Candidates, winner.candidate) || slices.Contains(cut.Candidates, rejected.candidate) {
		t.Fatalf("cut at capacity: %d candidates, close %s, error %v", len(cut.Candidates), cut.ClosedAt, err)
	}
	pending := reservePodAdmissionJob(t, first, "pending-after-capacity")
	pending.ActivationID, pending.ProfileDigest = job.ActivationID, job.ProfileDigest
	resolvePodAdmissionJob(t, first, pending)
	closed := pending.Ticket.openGate()
	closed.Pair.Generation++
	if _, err := first.Close(ctx, closed); err != nil {
		t.Fatal(err)
	}
	if err := second.RegisterPodAttempt(ctx, pending, rejected.candidate); !errors.Is(err, ErrStale) {
		t.Fatalf("a Pod attempt crossed the newer closed gate: %v", err)
	}
}

func TestPostgresPodAdmissionChecksTrustedDeadlineAfterActivationLock(t *testing.T) {
	config, admin := postgresPodAdmissionFixture(t)
	journal := openPostgresPodAdmission(t, config, new(postgresJobLedgerWAL))
	const creator = "system:serviceaccount:kube-system:job-controller"
	const creatorUID = "job-controller-uid"
	profile, activation := postgresJobTestDigest("1"), uuid.NewString()
	_, ticket := postgresJobTestTicket("trusted-pod")
	slot := ticket.Slot
	if _, err := admin.Exec(t.Context(), activatePostgresPodAdmission, activation, ticket.Scope.InstallationID,
		slot.ClusterID, slot.Namespace, slot.NamespaceUID, profile, creator, creatorUID); err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name   string
		suffix string
		replay bool
	}{
		{name: "first registration", suffix: "trusted-pod-create"},
		{name: "exact replay", suffix: "trusted-pod-replay", replay: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			gate, ticket := postgresJobTestTicket(test.suffix)
			if _, err := journal.Close(ctx, gate); err != nil {
				t.Fatal(err)
			}
			checkpointPostgresJobGate(t, journal, gate)
			permit := postgresJobTestOpeningPermit(gate)
			permit.Admission = PolicyAdmission{Gate: gate, PolicyGeneration: 3, PolicyID: "supply-chain", PolicyRevision: "p2",
				PolicyDigest: postgresJobTestDigest("b"), ActivationBundleDigest: permit.BarrierDigest}
			open, err := journal.Open(ctx, gate, permit)
			if err != nil {
				t.Fatal(err)
			}
			admission := permit.Admission
			admission.Gate, admission.ManifestDigest = open, postgresJobTestDigest("c")
			if err := admin.QueryRow(ctx, `SELECT pg_catalog.clock_timestamp() + interval '3 seconds'`).Scan(&admission.UsableUntil); err != nil {
				t.Fatal(err)
			}
			if _, dispatch, err := journal.Reserve(ctx, ticket, admission); err != nil || !dispatch {
				t.Fatalf("reserve trusted Job: dispatch=%t, %v", dispatch, err)
			}
			job := PodAdmissionJob{Ticket: ticket, JobUID: uuid.NewString(), ActivationID: activation, ProfileDigest: profile}
			resolvePodAdmissionJob(t, journal, job)
			candidate := PodAttemptCandidate{PodUID: uuid.NewString(), PodName: "trusted-pod", AdmissionUID: uuid.NewString(),
				ShapeDigest: postgresJobTestDigest("2"), CreatorName: creator, CreatorUID: creatorUID}
			var want []PodAttemptCandidate
			if test.replay {
				if err := journal.RegisterPodAttempt(ctx, job, candidate); err != nil {
					t.Fatalf("register while trusted proof is fresh: %v", err)
				}
				want = []PodAttemptCandidate{candidate}
			}

			retirement := holdPostgresPodAdmissionRetirement(t, admin, activation)
			result := make(chan error, 1)
			go func() { result <- journal.RegisterPodAttempt(ctx, job, candidate) }()
			awaitPostgresJobLock(t, ctx, admin, retirement.Conn().PgConn().PID(), admission.UsableUntil)
			if _, err := retirement.Exec(ctx, `SELECT pg_catalog.pg_sleep_until($1::timestamptz)`, admission.UsableUntil); err != nil {
				t.Fatal(err)
			}
			if err := retirement.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			var expired *pgconn.PgError
			if err := <-result; !errors.Is(err, ErrUnavailable) || !errors.As(err, &expired) ||
				expired.Code != "23514" || expired.Message != "Job Pod admission requires fresh trusted proof" {
				t.Fatalf("expired attempt passed the lock wait: %v", err)
			}
			cut, err := journal.ClosePodAdmission(ctx, job.Ticket.openGate(), job)
			if err != nil || cut.ClosedAt.IsZero() || !slices.Equal(cut.Candidates, want) {
				t.Fatalf("unexpected candidates after deadline: %+v, %v", cut, err)
			}
		})
	}
}

func TestPostgresPodAdmissionRejectsPrivilegeAndContractDrift(t *testing.T) {
	t.Run("missing Pod admission contract", func(t *testing.T) {
		config, _ := postgresJobLedgerFixture(t)
		wal := new(postgresJobLedgerWAL)
		openPostgresJobLedger(t, config, wal)
		if journal, err := OpenPodAdmissionPostgres(t.Context(), config, wal); journal != nil || !errors.Is(err, ErrUnavailable) {
			if journal != nil {
				journal.Shutdown()
			}
			t.Fatalf("startup accepted a missing Pod admission contract: %v", err)
		}
	})
	config, admin := postgresPodAdmissionFixture(t)
	wal := new(postgresJobLedgerWAL)
	openPostgresPodAdmission(t, config, wal)
	ctx := t.Context()
	for _, test := range []struct {
		name, change, restore string
	}{
		{
			name:    "historical lifetime insert",
			change:  `GRANT INSERT ON iori_job_ledger.pod_admission_lifetimes TO iori_job_ledger_test_login`,
			restore: `REVOKE INSERT ON iori_job_ledger.pod_admission_lifetimes FROM iori_job_ledger_test_login`,
		},
		{
			name:    "runtime attempt number insert",
			change:  `GRANT INSERT (attempt_number) ON iori_job_ledger.pod_attempts TO iori_job_ledger_test_login`,
			restore: `REVOKE INSERT (attempt_number) ON iori_job_ledger.pod_attempts FROM iori_job_ledger_test_login`,
		},
		{
			name: "update through membership without automatic inheritance",
			change: `CREATE ROLE iori_job_pod_attempt_drift NOLOGIN;
				GRANT UPDATE (creator_uid) ON iori_job_ledger.pod_attempts TO iori_job_pod_attempt_drift;
				GRANT iori_job_pod_attempt_drift TO iori_job_ledger_test_login WITH INHERIT FALSE`,
			restore: `REVOKE iori_job_pod_attempt_drift FROM iori_job_ledger_test_login;
				REVOKE UPDATE (creator_uid) ON iori_job_ledger.pod_attempts FROM iori_job_pod_attempt_drift;
				DROP ROLE iori_job_pod_attempt_drift`,
		},
		{
			name:    "disabled reservation guard",
			change:  `ALTER TABLE iori_job_ledger.runs DISABLE TRIGGER preregister_pod_admission`,
			restore: `ALTER TABLE iori_job_ledger.runs ENABLE ALWAYS TRIGGER preregister_pod_admission`,
		},
		{
			name:    "guard search path",
			change:  `ALTER FUNCTION iori_job_ledger.guard_pod_attempt() SET search_path = public`,
			restore: `ALTER FUNCTION iori_job_ledger.guard_pod_attempt() SET search_path = pg_catalog, pg_temp`,
		},
		{
			name: "attempt capacity bound",
			change: `ALTER TABLE iori_job_ledger.pod_attempts DROP CONSTRAINT pod_attempt_number_bounds;
				ALTER TABLE iori_job_ledger.pod_attempts ADD CONSTRAINT pod_attempt_number_bounds CHECK (attempt_number BETWEEN 1 AND 2048)`,
			restore: `ALTER TABLE iori_job_ledger.pod_attempts DROP CONSTRAINT pod_attempt_number_bounds;
				ALTER TABLE iori_job_ledger.pod_attempts ADD CONSTRAINT pod_attempt_number_bounds CHECK (attempt_number BETWEEN 1 AND 1024)`,
		},
		{
			name:   "active namespace uniqueness",
			change: `DROP INDEX iori_job_ledger.pod_admission_active_namespace`,
			restore: `CREATE UNIQUE INDEX pod_admission_active_namespace ON iori_job_ledger.pod_admission_activations
				(installation_id, cluster_id, namespace_uid) WHERE retired_at IS NULL`,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := admin.Exec(ctx, test.change, pgx.QueryExecModeSimpleProtocol); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := admin.Exec(ctx, test.restore, pgx.QueryExecModeSimpleProtocol); err != nil {
					t.Error(err)
				}
			})
			if journal, err := OpenPodAdmissionPostgres(ctx, config, wal); journal != nil || !errors.Is(err, ErrUnavailable) {
				if journal != nil {
					journal.Shutdown()
				}
				t.Fatalf("opt-in admission ledger accepted catalog drift: %v", err)
			}
			openPostgresJobLedger(t, config, wal)
		})
	}
	openPostgresPodAdmission(t, config, wal)
}

func postgresPodAdmissionFixture(t *testing.T) (*pgxpool.Config, *pgx.Conn) {
	t.Helper()
	var contracts []string
	for _, name := range []string{"20261205130000_job_ledger.sql", "20261205140000_job_outcomes.sql",
		"20261213020000_job_fence_dispatch.sql", "20261213030000_job_pod_attempts.sql"} {
		sql := readPostgresJobMigration(t, name)
		contracts = append(contracts, sql, sql)
	}
	return postgresJobLedgerFixture(t, contracts...)
}

func openPostgresPodAdmission(t *testing.T, config *pgxpool.Config, wal *postgresJobLedgerWAL) *Postgres {
	t.Helper()
	journal, err := OpenPodAdmissionPostgres(t.Context(), config, wal)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(journal.Shutdown)
	return journal
}

func holdPostgresPodAdmissionRetirement(t *testing.T, admin *pgx.Conn, activation string) pgx.Tx {
	t.Helper()
	ctx := t.Context()
	// Keep the observer in autocommit so each poll gets fresh backend activity.
	blocker, err := pgx.ConnectConfig(ctx, admin.Config())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = blocker.Close(context.Background()) })
	retirement, err := blocker.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = retirement.Rollback(context.Background()) })
	if _, err := retirement.Exec(ctx, `UPDATE iori_job_ledger.pod_admission_activations SET retired_at = pg_catalog.clock_timestamp()
		WHERE activation_id = $1::text::uuid`, activation); err != nil {
		t.Fatalf("retire admission profile: %v", err)
	}
	return retirement
}

func reservePodAdmissionJob(t *testing.T, ledger *Postgres, suffix string) PodAdmissionJob {
	t.Helper()
	gate, ticket := postgresJobTestTicket(suffix)
	openPostgresJobGate(t, ledger, gate)
	if _, permit, err := ledger.Reserve(t.Context(), ticket, PolicyAdmission{Gate: ticket.openGate()}); err != nil || !permit {
		t.Fatalf("reserve Job: permit=%t, %v", permit, err)
	}
	return PodAdmissionJob{Ticket: ticket, JobUID: uuid.NewString()}
}

func resolvePodAdmissionJob(t *testing.T, ledger *Postgres, job PodAdmissionJob) {
	t.Helper()
	if _, err := ledger.Resolve(t.Context(), job.Ticket, Physical{UID: job.JobUID, Kind: PhysicalRun}); err != nil {
		t.Fatalf("bind physical Job UID: %v", err)
	}
}

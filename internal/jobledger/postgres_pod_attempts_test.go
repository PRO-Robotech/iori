// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobledger

import (
	"errors"
	"reflect"
	"testing"

	"github.com/google/uuid"
)

func TestPostgresPodAdmissionRequiresPreregistrationAndKeepsTheFirstCut(t *testing.T) {
	var contracts []string
	for _, name := range []string{"20261205130000_job_ledger.sql", "20261205140000_job_outcomes.sql",
		"20261213020000_job_fence_dispatch.sql", "20261213030000_job_pod_attempts.sql"} {
		sql := readPostgresJobMigration(t, name)
		contracts = append(contracts, sql, sql)
	}
	config, admin := postgresJobLedgerFixture(t, contracts...)
	wal := new(postgresJobLedgerWAL)
	first, second := openPostgresJobLedger(t, config, wal), openPostgresJobLedger(t, config, wal)
	ctx := t.Context()
	old := reservePodAdmissionJob(t, first, "older-pod-attempts")
	profile := postgresJobTestDigest("1")
	activation := uuid.NewString()
	const creator = "system:serviceaccount:kube-system:job-controller"
	const creatorUID = "job-controller-uid"
	slot := old.Ticket.Slot
	const activate = `INSERT INTO iori_job_ledger.pod_admission_activations
		(activation_id, installation_id, cluster_id, object_namespace, namespace_uid, profile_digest, creator_name, creator_uid)
		VALUES ($1::text::uuid, $2, $3, $4, $5, $6, $7, $8)`
	activationArgs := []any{activation, old.Ticket.Scope.InstallationID, slot.ClusterID, slot.Namespace, slot.NamespaceUID,
		profile, creator, creatorUID}
	if _, err := first.pool.Exec(ctx, activate, activationArgs...); err == nil {
		t.Fatal("runtime SQL role installed its own activation")
	}
	if _, err := admin.Exec(ctx, activate, activationArgs...); err != nil {
		t.Fatalf("install verified Pod admission profile: %v", err)
	}
	old.ActivationID, old.ProfileDigest = activation, profile
	resolvePodAdmissionJob(t, first, old)
	if cut, err := first.ClosePodAdmission(ctx, old); !cut.ClosedAt.IsZero() || !errors.Is(err, ErrUnavailable) {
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
	cut, err := first.ClosePodAdmission(ctx, current)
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
	if got, err := second.ClosePodAdmission(ctx, current); err != nil || !reflect.DeepEqual(got, cut) {
		t.Fatalf("repeat close = %+v, %v, want %+v", got, err, cut)
	}

	uncertain := reservePodAdmissionJob(t, first, "unconfirmed-pod-cut")
	uncertain.ActivationID, uncertain.ProfileDigest = activation, profile
	resolvePodAdmissionJob(t, first, uncertain)
	wal.reject.Store(true)
	if got, err := first.ClosePodAdmission(ctx, uncertain); !got.ClosedAt.IsZero() || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unconfirmed close returned evidence: %+v, %v", got, err)
	}
	wal.reject.Store(false)
	conflict.PodUID, conflict.AdmissionUID = uuid.NewString(), uuid.NewString()
	if err := second.RegisterPodAttempt(ctx, uncertain, conflict); !errors.Is(err, ErrDenied) {
		t.Fatalf("registration after the first close acknowledgement was lost: %v", err)
	}
	if got, err := second.ClosePodAdmission(ctx, uncertain); got.ClosedAt.IsZero() || len(got.Candidates) != 0 || err != nil {
		t.Fatalf("recover committed cut: %+v, %v", got, err)
	}

	if _, err := admin.Exec(ctx, `UPDATE iori_job_ledger.pod_admission_activations SET retired_at = pg_catalog.clock_timestamp()
		WHERE activation_id = $1::text::uuid`, activation); err != nil {
		t.Fatalf("retire admission profile: %v", err)
	}
	if got, err := first.ClosePodAdmission(ctx, current); !got.ClosedAt.IsZero() || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a retired activation supplied an active cut: %+v, %v", got, err)
	}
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

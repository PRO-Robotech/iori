// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobledger

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestPostgresNativeTerminalCutUsesOriginalActivation(t *testing.T) {
	config, admin := postgresPodAdmissionFixture(t)
	wal := new(postgresJobLedgerWAL)
	writer, replacement := openPostgresPodAdmission(t, config, wal), openPostgresPodAdmission(t, config, wal)
	ctx := t.Context()
	namespace := uuid.NewString()
	creator := uuid.NewString()
	reserve := func(environment, run string) PodAdmissionJob {
		t.Helper()
		address := store.Address{AccountID: "acc00000000000000001", ProjectID: "prj00000000000000001",
			ApplicationID: "iap-00000000000000001", EnvironmentID: environment}
		scope := Scope{InstallationID: "iori-mvp", OwnerID: "native-jobs", TargetID: "native-jobs", Address: address}
		key := Key{InstallationID: scope.InstallationID, Address: address, ComponentID: "migrate", RunKey: run}
		_, digest, _ := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "jobs", TargetID: "native-jobs"}})
		gate := Gate{Scope: scope, Pair: Pair{Generation: 1, Revision: 1, TargetsDigest: digest}, ControllerID: "sva00000000000000001"}
		ticket := Ticket{Key: key, Scope: scope, Pair: gate.Pair, ControllerID: gate.ControllerID,
			DefinitionDigest: postgresJobTestDigest("a"), ChangeDigest: postgresJobTestDigest("b"), ImageDigest: postgresJobTestDigest("c"),
			Slot:      Slot{ClusterID: "iori-kind", Namespace: address.AccountID, NamespaceUID: namespace, Name: JobName(key)},
			RunMarker: "run-" + postgresJobTestDigest("d")[7:], FenceMarker: "fence-" + postgresJobTestDigest("e")[7:]}
		openPostgresJobGate(t, writer, gate)
		if _, permit, err := writer.Reserve(ctx, ticket, PolicyAdmission{Gate: ticket.openGate()}); err != nil || !permit {
			t.Fatalf("reserve native Job: %v, %v", permit, err)
		}
		return PodAdmissionJob{Ticket: ticket, JobUID: uuid.NewString()}
	}
	activate := func(id, profile string) {
		t.Helper()
		if _, err := admin.Exec(ctx, activatePostgresPodAdmission, id, "iori-mvp", "iori-kind",
			"acc00000000000000001", namespace, profile, kubeobserve.NativeJobPodCreator, creator); err != nil {
			t.Fatal(err)
		}
	}
	preexisting := reserve("ien-00000000000000001", "before-enrollment")
	resolvePodAdmissionJob(t, writer, preexisting)
	activation, profile := uuid.NewString(), postgresJobTestDigest("1")
	activate(activation, profile)
	if cut, err := writer.CloseNativePodAdmission(ctx, preexisting.Ticket.openGate(), preexisting.Ticket, preexisting.JobUID); !errors.Is(err, ErrUnavailable) || !cut.ClosedAt.IsZero() {
		t.Fatalf("late enrollment vouched for a preexisting Job: %+v, %v", cut, err)
	}

	job := reserve("ien-00000000000000002", "approved")
	resolvePodAdmissionJob(t, writer, job)
	job.ActivationID, job.ProfileDigest = activation, profile
	candidate := PodAttemptCandidate{PodUID: uuid.NewString(), PodName: "native-job-pod", AdmissionUID: uuid.NewString(),
		ShapeDigest: postgresJobTestDigest("3"), CreatorName: kubeobserve.NativeJobPodCreator, CreatorUID: creator}
	if err := writer.RegisterPodAttempt(ctx, job, candidate); err != nil {
		t.Fatal(err)
	}
	checkLog := func(t *testing.T, j PodAdmissionJob, podName, podUID string, want *PodAttemptCandidate) {
		t.Helper()
		got, err := replacement.ReadJobLogAdmission(ctx, j.Ticket, j.JobUID, podName, podUID)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("read Job log admission: %+v, %v, want %+v", got, err, want)
		}
	}
	checkLog(t, job, candidate.PodName, candidate.PodUID, &candidate)
	if err := writer.RegisterPodAttempt(ctx, job, candidate); err != nil {
		t.Fatalf("log lookup changed the open admission set: %v", err)
	}
	wrongUID, wrongTicket, wrongGate := job, job, job
	wrongUID.JobUID = preexisting.JobUID
	wrongTicket.Ticket.ChangeDigest = postgresJobTestDigest("9")
	wrongGate.Ticket.Pair.Revision++
	for _, tc := range []struct {
		name            string
		job             PodAdmissionJob
		podName, podUID string
	}{
		{"wrong Job UID", wrongUID, candidate.PodName, candidate.PodUID},
		{"another Pod name", job, "another-pod", candidate.PodUID},
		{"another Pod UID", job, candidate.PodName, uuid.NewString()},
		{"another ticket", wrongTicket, candidate.PodName, candidate.PodUID},
		{"another gate", wrongGate, candidate.PodName, candidate.PodUID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkLog(t, tc.job, tc.podName, tc.podUID, nil)
		})
	}
	gate := job.Ticket.openGate()
	if cut, err := writer.CloseNativePodAdmission(ctx, gate, job.Ticket, preexisting.JobUID); !errors.Is(err, ErrDenied) || !cut.ClosedAt.IsZero() {
		t.Fatalf("different Job UID closed admission: %+v, %v", cut, err)
	}
	next := nextPostgresJobGate(gate)
	next.Open = false
	if cut, err := writer.CloseNativePodAdmission(ctx, next, job.Ticket, job.JobUID); !errors.Is(err, ErrStale) || !cut.ClosedAt.IsZero() {
		t.Fatalf("uninstalled successor closed admission: %+v, %v", cut, err)
	}
	wal.reject.Store(true)
	if got, err := replacement.ReadJobLogAdmission(ctx, job.Ticket, job.JobUID, candidate.PodName, candidate.PodUID); got != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unconfirmed log admission: %+v, %v", got, err)
	}
	if cut, err := writer.CloseNativePodAdmission(ctx, gate, job.Ticket, job.JobUID); !errors.Is(err, ErrUnavailable) || !cut.ClosedAt.IsZero() {
		t.Fatalf("closure escaped failed WAL confirmation: %+v, %v", cut, err)
	}
	wal.reject.Store(false)
	cut, err := replacement.CloseNativePodAdmission(ctx, gate, job.Ticket, job.JobUID)
	if err != nil || cut.Job != job || len(cut.Candidates) != 1 || cut.Candidates[0] != candidate || cut.ClosedAt.IsZero() {
		t.Fatalf("original closure did not survive a lost confirmation: %+v, %v", cut, err)
	}
	outcome := TerminalOutcome{State: Succeeded, RuntimeImageDigest: job.Ticket.ImageDigest, CompletedAt: time.Now(),
		ExecutionEvidenceRef: "execution-1", OutcomeRef: "result-1", Bindings: []OutcomeBinding{}}
	if _, err := writer.RecordOutcome(ctx, gate, job.Ticket, job.JobUID, outcome); err != nil {
		t.Fatal(err)
	}
	checkLog(t, job, candidate.PodName, candidate.PodUID, &candidate)

	unclosed := reserve("ien-00000000000000003", "before-retirement")
	resolvePodAdmissionJob(t, writer, unclosed)

	failed := reserve("ien-00000000000000004", "failed")
	failed.ActivationID, failed.ProfileDigest = activation, profile
	resolvePodAdmissionJob(t, writer, failed)
	failedPod := candidate
	failedPod.PodUID, failedPod.AdmissionUID = uuid.NewString(), uuid.NewString()
	if err := writer.RegisterPodAttempt(ctx, failed, failedPod); err != nil {
		t.Fatal(err)
	}
	failedGate := failed.Ticket.openGate()
	if _, err := writer.CloseNativePodAdmission(ctx, failedGate, failed.Ticket, failed.JobUID); err != nil {
		t.Fatal(err)
	}
	outcome.State, outcome.OutcomeRef = Failed, "result-2"
	if _, err := writer.RecordOutcome(ctx, failedGate, failed.Ticket, failed.JobUID, outcome); err != nil {
		t.Fatal(err)
	}
	checkLog(t, failed, failedPod.PodName, failedPod.PodUID, &failedPod)
	failedGate.Open = false
	failedGate.Pair.Revision++
	openPostgresJobGate(t, writer, failedGate)
	checkLog(t, failed, failedPod.PodName, failedPod.PodUID, nil)

	fenced := reserve("ien-00000000000000005", "fenced")
	fenceGate := fenced.Ticket.openGate()
	fenceGate.Open = false
	fenceGate.Pair.Revision++
	if _, err := writer.Close(ctx, fenceGate); err != nil {
		t.Fatal(err)
	}
	if claimed, err := writer.ClaimFence(ctx, fenceGate, fenced.Ticket); err != nil || !claimed {
		t.Fatalf("claim fence: %t, %v", claimed, err)
	}
	if _, err := writer.Resolve(ctx, fenced.Ticket, Physical{Kind: PhysicalFence, UID: fenced.JobUID}); err != nil {
		t.Fatal(err)
	}
	openPostgresJobGate(t, writer, fenceGate)
	checkLog(t, fenced, candidate.PodName, candidate.PodUID, nil)

	if _, err := admin.Exec(ctx, `UPDATE iori_job_ledger.pod_admission_activations SET retired_at = pg_catalog.clock_timestamp()
		WHERE activation_id = $1::text::uuid`, activation); err != nil {
		t.Fatal(err)
	}
	activate(uuid.NewString(), postgresJobTestDigest("2"))
	checkLog(t, job, candidate.PodName, candidate.PodUID, nil)
	if replay, err := writer.CloseNativePodAdmission(ctx, gate, job.Ticket, job.JobUID); err != nil || !reflect.DeepEqual(cut, replay) {
		t.Fatalf("replacement activation changed the historical cut: %+v, %v", replay, err)
	}
	if retry, err := writer.CloseNativePodAdmission(ctx, unclosed.Ticket.openGate(), unclosed.Ticket, unclosed.JobUID); !errors.Is(err, ErrUnavailable) || !retry.ClosedAt.IsZero() {
		t.Fatalf("replacement activation authorized a first cut for the retired lifetime: %+v, %v", retry, err)
	}
}

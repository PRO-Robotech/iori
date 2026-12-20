// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobledger

import (
	"errors"
	"reflect"
	"testing"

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
		job := PodAdmissionJob{Ticket: ticket, JobUID: uuid.NewString()}
		resolvePodAdmissionJob(t, writer, job)
		return job
	}
	activate := func(id, profile string) {
		t.Helper()
		if _, err := admin.Exec(ctx, activatePostgresPodAdmission, id, "iori-mvp", "iori-kind",
			"acc00000000000000001", namespace, profile, kubeobserve.NativeJobPodCreator, creator); err != nil {
			t.Fatal(err)
		}
	}
	preexisting := reserve("ien-00000000000000001", "before-enrollment")
	activation, profile := uuid.NewString(), postgresJobTestDigest("1")
	activate(activation, profile)
	if cut, err := writer.CloseNativePodAdmission(ctx, preexisting.Ticket.openGate(), preexisting.Ticket, preexisting.JobUID); !errors.Is(err, ErrUnavailable) || !cut.ClosedAt.IsZero() {
		t.Fatalf("late enrollment vouched for a preexisting Job: %+v, %v", cut, err)
	}

	job := reserve("ien-00000000000000002", "approved")
	job.ActivationID, job.ProfileDigest = activation, profile
	candidate := PodAttemptCandidate{PodUID: uuid.NewString(), PodName: "native-job-pod", AdmissionUID: uuid.NewString(),
		ShapeDigest: postgresJobTestDigest("3"), CreatorName: kubeobserve.NativeJobPodCreator, CreatorUID: creator}
	if err := writer.RegisterPodAttempt(ctx, job, candidate); err != nil {
		t.Fatal(err)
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
	if cut, err := writer.CloseNativePodAdmission(ctx, gate, job.Ticket, job.JobUID); !errors.Is(err, ErrUnavailable) || !cut.ClosedAt.IsZero() {
		t.Fatalf("closure escaped failed WAL confirmation: %+v, %v", cut, err)
	}
	wal.reject.Store(false)
	cut, err := replacement.CloseNativePodAdmission(ctx, gate, job.Ticket, job.JobUID)
	if err != nil || cut.Job != job || len(cut.Candidates) != 1 || cut.Candidates[0] != candidate || cut.ClosedAt.IsZero() {
		t.Fatalf("original closure did not survive a lost confirmation: %+v, %v", cut, err)
	}

	unclosed := reserve("ien-00000000000000003", "before-retirement")
	if _, err := admin.Exec(ctx, `UPDATE iori_job_ledger.pod_admission_activations SET retired_at = pg_catalog.clock_timestamp()
		WHERE activation_id = $1::text::uuid`, activation); err != nil {
		t.Fatal(err)
	}
	activate(uuid.NewString(), postgresJobTestDigest("2"))
	if replay, err := writer.CloseNativePodAdmission(ctx, gate, job.Ticket, job.JobUID); err != nil || !reflect.DeepEqual(cut, replay) {
		t.Fatalf("replacement activation changed the historical cut: %+v, %v", replay, err)
	}
	if retry, err := writer.CloseNativePodAdmission(ctx, unclosed.Ticket.openGate(), unclosed.Ticket, unclosed.JobUID); !errors.Is(err, ErrUnavailable) || !retry.ClosedAt.IsZero() {
		t.Fatalf("replacement activation authorized a first cut for the retired lifetime: %+v, %v", retry, err)
	}
}

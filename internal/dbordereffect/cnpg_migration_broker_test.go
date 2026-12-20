// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jobledger"
)

func TestCNPGMigrationBrokerPinsAdmittedPodAndExactWitness(t *testing.T) {
	f := newCNPGMigrationFixture(t)
	job, database := f.approval.Target.Job, f.approval.Target.Database
	pod := CNPGMigrationPod{Name: "run-pod", UID: uid(51)}
	witness := CNPGMigrationJobWitness{Pod: pod, ServiceAccountUID: uid(52), PodAuditID: uid(53),
		ImageDigest: job.ImageDigest, AdmittedTemplateDigest: domainDigest("fixture", []byte("template")), ValidUntil: time.Now().Add(time.Minute),
		Run: jobledger.ActiveRunQuery{Key: job.Key, Gate: job.Gate, DefinitionDigest: job.DefinitionDigest,
			ChangeDigest: domainDigest("fixture", []byte("change")), JobUID: uid(54),
			Slot: jobledger.Slot{ClusterID: database.Namespace.ClusterID, Namespace: job.Key.Address.AccountID,
				NamespaceUID: uid(55), Name: jobledger.JobName(job.Key)}}}
	current := witness
	broker, err := NewCNPGMigrationBroker(f.verifier,
		func(context.Context, jobledger.Key, CNPGMigrationPod) (CNPGMigrationJobWitness, error) {
			return current, nil
		},
		func(context.Context, CNPGMigrationDatabase) (CNPGMigrationMachineTLS, error) {
			t.Fatal("preparing a Pod dispatched tenant SQL")
			return CNPGMigrationMachineTLS{}, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	signature := f.sign(t, f.approval)
	prepare := func() (CNPGMigrationLeaseKey, error) { return broker.Prepare(t.Context(), f.approval, signature, pod) }
	key, err := prepare()
	if err != nil || key.JobUID != witness.Run.JobUID || key.PodUID != pod.UID || key.DecisionID != f.approval.DecisionID ||
		key.Database != database || key.Login == "" || key.LeaseDigest == "" {
		t.Fatalf("unexpected migration lease: %+v, %v", key, err)
	}
	current.ValidUntil = current.ValidUntil.Add(time.Minute)
	if got, err := prepare(); err != nil || got != key {
		t.Fatalf("renewed witness changed the lease: %+v, %v", got, err)
	}
	current.PodAuditID = uid(56)
	if got, err := prepare(); err != nil || got.LeaseDigest == key.LeaseDigest {
		t.Fatal("another audit record used the original durable lease")
	}
	for _, test := range []struct {
		name  string
		alter func(*CNPGMigrationJobWitness)
	}{
		{"other Pod UID", func(w *CNPGMigrationJobWitness) { w.Pod.UID = uid(57) }},
		{"expired witness", func(w *CNPGMigrationJobWitness) { w.ValidUntil = time.Now().Add(-time.Second) }},
		{"job generation drift", func(w *CNPGMigrationJobWitness) { w.Run.Gate.Pair.Generation++ }},
		{"different OCI image", func(w *CNPGMigrationJobWitness) { w.ImageDigest = f.approval.Target.Job.DefinitionDigest }},
		{"foreign namespace", func(w *CNPGMigrationJobWitness) { w.Run.Slot.Namespace = "elsewhere" }},
		{"other Kubernetes cluster", func(w *CNPGMigrationJobWitness) { w.Run.Slot.ClusterID = "elsewhere" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			current = witness
			test.alter(&current)
			if _, err := prepare(); !errors.Is(err, dborderowner.ErrDenied) {
				t.Fatalf("unmatched native witness was accepted: %v", err)
			}
		})
	}
}

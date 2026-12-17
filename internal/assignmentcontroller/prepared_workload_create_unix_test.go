//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

func TestNativeIdentityReservationFreezesAdmissionBeforeDispatch(t *testing.T) {
	for _, application := range []string{"", identityJournalKey().ApplicationID} {
		t.Run("application="+application, func(t *testing.T) {
			directory := t.TempDir()
			journal := openIdentityTestJournal(t, directory)
			key := identityJournalKey()
			key.ApplicationID = application
			attempt := identityJournalRecord(1)
			attempt.AdmissionRequired = true
			if changed, err := journal.CompareAndSwapWorkloadIdentity(t.Context(), key, nil, &attempt); changed ||
				!errors.Is(err, errRecoveryRequired) {
				t.Fatalf("incomplete guarded reservation = %t, %v", changed, err)
			}
			attempt.Prepared = preparedIdentityFixture(t, key, attempt)
			mustSwapIdentity(t, journal, key, nil, &attempt)
			if err := journal.Close(); err != nil {
				t.Fatal(err)
			}
			journal = openIdentityTestJournal(t, directory)
			got, err := journal.LoadWorkloadIdentity(t.Context(), key)
			if err != nil || got == nil || *got != attempt {
				t.Fatalf("atomic reservation failed to survive restart: %v", err)
			}
			changed := attempt
			changed.AdmissionRequired = false
			changed.UID = "lifetime-a"
			if ok, err := journal.CompareAndSwapWorkloadIdentity(t.Context(), key, &attempt, &changed); ok ||
				!errors.Is(err, errRecoveryRequired) {
				t.Fatalf("admission mode changed on completion: %t, %v", ok, err)
			}
			mustSwapIdentity(t, journal, key, &attempt, nil)
			legacy := attempt
			legacy.AdmissionRequired = false
			mustSwapIdentity(t, journal, key, nil, &legacy)
			if ok, err := journal.CompareAndSwapWorkloadIdentity(t.Context(), key, &legacy, &attempt); ok ||
				!errors.Is(err, errRecoveryRequired) {
				t.Fatalf("upgraded unguarded reservation in place: %t, %v", ok, err)
			}
		})
	}
}

func TestPreparedWorkloadCreateIdentitySnapshotLifecycle(t *testing.T) {
	for _, application := range []string{"", identityJournalKey().ApplicationID} {
		t.Run("application="+application, func(t *testing.T) {
			directory := t.TempDir()
			journal := openIdentityTestJournal(t, directory)
			key := identityJournalKey()
			key.ApplicationID = application
			attempt := identityJournalRecord(1)
			prepared := preparedIdentityFixture(t, key, attempt)
			mustSwapIdentity(t, journal, key, nil, &attempt)
			if _, err := ReadPreparedWorkloadCreate(t.Context(), directory, prepared.Key); !errors.Is(err, errRecoveryRequired) {
				t.Fatalf("an unarmed reservation was returned: %v", err)
			}

			armed := attempt
			armed.Prepared = prepared
			mustSwapIdentity(t, journal, key, &attempt, &armed)
			// A webhook has a private atomic snapshot even if the dispatch
			// process is occupying its own journal gate.
			journal.workloadIdentities <- struct{}{}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			got, err := ReadPreparedWorkloadCreate(ctx, directory, prepared.Key)
			cancel()
			journal.unlockWorkloadIdentity()
			if err != nil || got != prepared {
				t.Fatalf("receipt during locked writer operation = %+v, %v", got.Key, err)
			}

			drift := armed
			drift.Prepared.Scope.Address.ProjectID = "foreign-project"
			if changed, err := journal.CompareAndSwapWorkloadIdentity(t.Context(), key, &armed, &drift); changed ||
				!errors.Is(err, errRecoveryRequired) {
				t.Fatalf("an armed intent could be changed: %t, %v", changed, err)
			}
			mismatch := prepared.Key
			mismatch.Marker = identityJournalRecord(2).Marker
			if _, err := ReadPreparedWorkloadCreate(t.Context(), directory, mismatch); !errors.Is(err, errRecoveryRequired) {
				t.Fatalf("a different marker opened the receipt: %v", err)
			}

			if err := journal.Close(); err != nil {
				t.Fatal(err)
			}
			journal = openIdentityTestJournal(t, directory)
			complete := armed
			complete.UID = "confirmed-uid"
			mustSwapIdentity(t, journal, key, &armed, &complete)
			if _, err := ReadPreparedWorkloadCreate(t.Context(), directory, prepared.Key); !errors.Is(err, errRecoveryRequired) {
				t.Fatalf("a completed CREATE receipt remained usable: %v", err)
			}
		})
	}
}

func TestPreparedWorkloadCreateIdentityRejectsExpiredRolledBackOrTamperedProof(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*kubeobserve.WorkloadIdentityRecord)
	}{
		{name: "expired", edit: func(record *kubeobserve.WorkloadIdentityRecord) {
			record.Prepared.ExpiresUnix = time.Now().Add(-time.Minute).Unix()
		}},
		{name: "wrong digest", edit: func(record *kubeobserve.WorkloadIdentityRecord) {
			record.Prepared.ObjectDigest = identityJournalRecord(2).Marker
		}},
		{name: "different parent UID", edit: func(record *kubeobserve.WorkloadIdentityRecord) {
			record.Prepared.NamespaceUID = "replacement-namespace"
		}},
		{name: "another account", edit: func(record *kubeobserve.WorkloadIdentityRecord) {
			record.Prepared.Scope.Address.AccountID = "another-account"
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			journal := openIdentityTestJournal(t, t.TempDir())
			key := identityJournalKey()
			attempt := identityJournalRecord(1)
			armed := attempt
			armed.Prepared = preparedIdentityFixture(t, key, attempt)
			mustSwapIdentity(t, journal, key, nil, &attempt)
			mustSwapIdentity(t, journal, key, &attempt, &armed)
			test.edit(&armed)
			raw, err := json.Marshal(workloadIdentityJournalEntry{Version: workloadIdentityJournalVersion, Key: key, Record: &armed})
			if err != nil {
				t.Fatal(err)
			}
			if err := trustedfile.WritePrivate(journal.workloadIdentityPath(key), raw); err != nil {
				t.Fatal(err)
			}
			if _, err := ReadPreparedWorkloadCreate(t.Context(), journal.directory, armed.Prepared.Key); !errors.Is(err, errRecoveryRequired) {
				t.Fatalf("changed prepared receipt was usable: %v", err)
			}
		})
	}
	t.Run("known-unsent release", func(t *testing.T) {
		journal := openIdentityTestJournal(t, t.TempDir())
		key := identityJournalKey()
		attempt := identityJournalRecord(1)
		armed := attempt
		armed.Prepared = preparedIdentityFixture(t, key, attempt)
		mustSwapIdentity(t, journal, key, nil, &attempt)
		mustSwapIdentity(t, journal, key, &attempt, &armed)
		mustSwapIdentity(t, journal, key, &armed, nil)
		if _, err := ReadPreparedWorkloadCreate(t.Context(), journal.directory, armed.Prepared.Key); !errors.Is(err, errRecoveryRequired) {
			t.Fatalf("canceled pre-dispatch receipt remained usable: %v", err)
		}
	})
}

func preparedIdentityFixture(t *testing.T, key kubeobserve.WorkloadIdentityKey, attempt kubeobserve.WorkloadIdentityRecord) kubeobserve.PreparedWorkloadCreate {
	t.Helper()
	applicationID := identityJournalKey().ApplicationID
	lookup := kubeobserve.PreparedWorkloadCreateKey{
		ClusterID: key.ClusterID, Kind: "Namespace", Name: key.AccountID, Marker: attempt.Marker,
	}
	var namespaceUID kubeobserve.UID
	annotations := map[string]string{kubeobserve.WorkloadIdentityIntentAnnotation: lookup.Marker}
	if key.ApplicationID != "" {
		lookup.Kind, lookup.Namespace, lookup.Name = "ServiceAccount", key.AccountID, key.ApplicationID
		namespaceUID = "parent-namespace"
		annotations[kubeobserve.WorkloadIdentityNamespaceUIDAnnotation] = string(namespaceUID)
	}
	metadata := map[string]any{"name": lookup.Name, "annotations": annotations}
	object := map[string]any{"apiVersion": "v1", "kind": lookup.Kind, "metadata": metadata}
	if lookup.Namespace != "" {
		metadata["namespace"] = lookup.Namespace
		object["automountServiceAccountToken"] = false
	}
	raw, err := json.Marshal(object)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := jcs.Transform(raw)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := nativecreate.Digest(canonical)
	if err != nil {
		t.Fatal(err)
	}
	return kubeobserve.PreparedWorkloadCreate{
		Key: lookup, Operation: "CREATE",
		Scope: kubeobserve.PreparedWorkloadCreateScope{
			InstallationID: "installation", ControllerID: "controller-a", TargetID: "initial-workload", ComponentID: "worker",
			Address: fenceproof.Address{AccountID: key.AccountID, ApplicationID: applicationID, ProjectID: "project-a",
				EnvironmentID: "ien-00000000000000001"},
			Generation: 1, Revision: 4, TargetsDigest: attempt.Binding, SpecDigest: attempt.Binding, PolicyDigest: attempt.Binding,
		},
		Actor: kubeobserve.PreparedWorkloadCreateActor{
			Username: "system:serviceaccount:prt-iori:iori-controller", UID: "controller-sa-uid",
			Namespace: "prt-iori", ServiceAccount: "iori-controller", PodName: "iori-controller-pod", PodUID: preparedFixturePodUID,
		},
		NamespaceUID: namespaceUID, ObjectJSON: string(canonical), ObjectDigest: digest, AuditID: attempt.AuditID,
		ExpiresUnix: time.Now().Add(20 * time.Second).Unix(),
	}
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestTerminalContainerExecJournalRequiresTheExactBirthAndCurrentEpoch(t *testing.T) {
	path, runtime, birth, _ := birthJournalFixture(t)
	birth.Key.PodUID = "88888888-aabb-4ccc-9ddd-eeeeeeeeeeee"
	journal, err := OpenManifestBirthJournal(t.Context(), path, birth.Key.Scope, runtime)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = journal.Close() })
	proof := newTerminalContainerExecFact(birth)
	checkUnavailable := func(key ManifestBirthKey, want error) {
		t.Helper()
		if got, err := journal.ReadTerminalContainerExec(t.Context(), key); !errors.Is(err, want) || got != (TerminalContainerExec{}) {
			t.Fatalf("terminal exec mismatch = %+v, %v; want %v", got, err, want)
		}
	}
	checkUnavailable(birth.Key, ErrRuntimeUnavailable)
	if err := journal.RecordTerminalContainerExec(t.Context(), proof); !errors.Is(err, ErrRuntimeUnavailable) {
		t.Fatalf("accepted terminal evidence without an exact CREATE: %v", err)
	}
	if err := journal.recordManifestBirth(t.Context(), birth); err != nil {
		t.Fatal(err)
	}
	changed := proof
	changed.Birth.ManifestSize++
	if err := journal.RecordTerminalContainerExec(t.Context(), changed); !errors.Is(err, ErrRuntimeUnavailable) {
		t.Fatalf("accepted evidence with another CREATE descriptor: %v", err)
	}
	checkUnavailable(birth.Key, ErrRuntimeUnavailable)
	if err := journal.RecordTerminalContainerExec(t.Context(), proof); err != nil {
		t.Fatal(err)
	}

	file := filepath.Join(path, terminalContainerExecFile(birth.Key))
	stat, err := os.Stat(file)
	if err != nil || stat.Mode() != 0600 {
		t.Fatalf("proof file = %+v, %v", stat, err)
	}
	// The fixture supplies a Unix peer and a keyed CREATE receipt. It has
	// no CRI or native task handler to answer a live check.
	if got, err := journal.ReadTerminalContainerExec(t.Context(), birth.Key); err != nil || got != proof {
		t.Fatalf("historical read = %+v, %v", got, err)
	}
	otherAttempt := birth.Key
	otherAttempt.Attempt++
	checkUnavailable(otherAttempt, ErrRuntimeUnavailable)
	otherEpoch := birth.Key
	otherEpoch.Scope.RuntimeEpoch = "retired"
	checkUnavailable(otherEpoch, ErrRuntimeConfig)
	changed = proof
	changed.ExitObservedBootNS++
	if err := journal.RecordTerminalContainerExec(t.Context(), changed); !errors.Is(err, ErrRuntimeUnavailable) || !journal.Active() {
		t.Fatalf("attempted replacement = %v, epoch active = %v", err, journal.Active())
	}
	checkUnavailable(birth.Key, ErrRuntimeUnavailable)
	raw, err := os.ReadFile(file)
	original, encodeErr := encodeBirthJournalRecord(proof)
	if err != nil || encodeErr != nil || string(raw) != string(original) {
		t.Fatalf("terminal file changed after its epoch retired: read %v, encode %v", err, encodeErr)
	}
	if reopened, err := OpenManifestBirthJournal(t.Context(), path, birth.Key.Scope, runtime); err == nil {
		_ = reopened.Close()
		t.Fatal("terminal evidence epoch reopened")
	}
}

func TestTerminalContainerExecJournalClosesOnAmbiguousFsync(t *testing.T) {
	path, runtime, birth, _ := birthJournalFixture(t)
	birth.Key.PodUID = "88888888-aabb-4ccc-9ddd-eeeeeeeeeeee"
	journal, err := OpenManifestBirthJournal(t.Context(), path, birth.Key.Scope, runtime)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = journal.Close() })
	if err := journal.recordManifestBirth(t.Context(), birth); err != nil {
		t.Fatal(err)
	}
	var writes int
	journal.writeTerminalRecord = func(dir *os.File, name string, raw []byte) error {
		writes++
		if err := publishBirthJournalFile(dir, name, raw); err != nil {
			t.Fatalf("could not publish the ambiguous proof: %v", err)
		}
		return unix.EIO
	}
	proof := newTerminalContainerExecFact(birth)
	if err := journal.RecordTerminalContainerExec(t.Context(), proof); !errors.Is(err, ErrRuntimeUnavailable) || !journal.Active() {
		t.Fatalf("ambiguous commit = %v, epoch active = %v", err, journal.Active())
	}
	if _, err := os.Stat(filepath.Join(path, terminalContainerExecFile(birth.Key))); err != nil {
		t.Fatalf("ambiguous commit has no visible filename: %v", err)
	}
	if got, err := journal.ReadTerminalContainerExec(t.Context(), birth.Key); !errors.Is(err, ErrRuntimeUnavailable) || got != (TerminalContainerExec{}) {
		t.Fatalf("read an ambiguously committed terminal proof: %+v, %v", got, err)
	}
	if got, err := journal.ReadManifestBirth(t.Context(), birth.Key); err != nil || got != birth {
		t.Fatalf("CREATE history failed after the ambiguous terminal commit: %+v, %v", got, err)
	}
	if err := journal.RecordTerminalContainerExec(t.Context(), proof); !errors.Is(err, ErrRuntimeUnavailable) || writes != 1 {
		t.Fatalf("retried an ambiguous commit = %v, writes %d", err, writes)
	}
}

func newTerminalContainerExecFact(birth ManifestBirth) TerminalContainerExec {
	birth.Key.PodUID = "88888888-aabb-4ccc-9ddd-eeeeeeeeeeee"
	exec := newContainerExecFact()
	exec.Key = birth.Key
	exec.BootID, _, _ = strings.Cut(birth.Key.Scope.RuntimeIncarnation, ".")
	return TerminalContainerExec{
		JobUID: "77777777-aabb-4ccc-9ddd-eeeeeeeeeeee", Birth: birth, Exec: exec,
		Prepare: ContainerPrepareObservation{
			Marker: workloaddelivery.PrepareMarker{
				Version: workloaddelivery.PrepareWireVersion, AttemptID: "99999999-aabb-4ccc-9ddd-eeeeeeeeeeee",
				Pod: workloaddelivery.PrepareQuery{PodUID: string(birth.Key.PodUID), PodName: "fixture-job-pod", ProfileID: "profile",
					LaunchPlanDigest: "sha256:" + strings.Repeat("a", 64), MaterialDigest: "sha256:" + strings.Repeat("b", 64)},
				ReceiptDigest: "sha256:" + strings.Repeat("c", 64),
			},
			Inode: 1<<54 + 5, Device: 3, MountID: 1<<54 + 6, ObservedBootNS: exec.LauncherExecBootNS,
		},
		LauncherEvent: ContainerExecEvent{
			Ordinal: 1, ExecBootNS: exec.LauncherExecBootNS, ProcessStartBootNS: exec.ProcessStartBootNS,
			HostPID: exec.HostPID, FormerHostTID: exec.HostPID, Inode: 1<<54 + 1, Device: 2,
			MountFlags: readOnlyExecMountFlag, MountID: 1<<54 + 3,
		},
		ApplicationEvent: ContainerExecEvent{
			Ordinal: 2, ExecBootNS: exec.ApplicationExecBootNS, ProcessStartBootNS: exec.ProcessStartBootNS,
			HostPID: exec.HostPID, FormerHostTID: exec.HostPID + 1, Inode: 1<<54 + 2, Device: 2,
			MountFlags: readOnlyExecMountFlag, MountID: 1<<54 + 4,
		},
		ExitObservedBootNS: exec.ApplicationExecBootNS + 1,
	}
}

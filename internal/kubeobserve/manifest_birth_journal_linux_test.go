// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/sys/unix"
)

func TestManifestBirthJournalRecordsTheVerifiedCreatedContainer(t *testing.T) {
	fixture, created := newCreatedContainerdMetadataFixture()
	runtime := serveContainerdMetadataFixture(t, fixture)
	var err error
	runtime.Incarnation, err = RuntimeIncarnation(t.Context(), runtime)
	if err != nil {
		t.Fatal(err)
	}
	scope := newManifestFixture().scope
	scope.RuntimeIncarnation = runtime.Incarnation
	journal, err := OpenManifestBirthJournal(t.Context(), privateBirthJournalDir(t), scope, runtime)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	reader, err := NewContainerdMetadataReader(runtime)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	key := ManifestBirthKey{Scope: scope, NamespaceUID: "verified-namespace", PodUID: created.Pod.UID,
		SandboxID: created.SandboxID, ContainerName: created.ContainerName, ContainerID: created.ContainerID, Attempt: created.Attempt}
	assertNoBirth(t, journal, key)
	birth, err := journal.RecordCreatedContainer(t.Context(), reader, created, key.NamespaceUID, fixture.expected)
	if err != nil || birth.Key != key || birth.ImageReference != fixture.expected.reference() ||
		birth.ManifestDigest != fixture.expected.ManifestDigest || birth.ConfigDigest != fixture.expected.ConfigDigest ||
		!birth.ContainerCreatedAt.Equal(fixture.container.CreatedAt.AsTime()) || birth.RecordedAt.IsZero() {
		t.Fatalf("guarded CREATE returned %+v, %v", birth, err)
	}
	if stored, err := journal.ReadManifestBirth(t.Context(), key); err != nil || stored != birth {
		t.Fatalf("guarded CREATE history returned %+v, %v", stored, err)
	}
	fixture.calls.Store(0)
	fixture.created.statusCalls.Store(0)
	fixture.created.taskCalls.Store(0)
	if repeated, err := journal.RecordCreatedContainer(t.Context(), reader, created, key.NamespaceUID, fixture.expected); err != nil || repeated != birth {
		t.Fatalf("guarded CREATE retry returned %+v, %v", repeated, err)
	}
}

func TestManifestBirthJournalRetainsOneDurableFactPerPhysicalID(t *testing.T) {
	path, runtime, birth, _ := birthJournalFixture(t)
	journal, err := OpenManifestBirthJournal(t.Context(), path, birth.Key.Scope, runtime)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = journal.Close() })
	assertNoBirth(t, journal, birth.Key)

	competing := birth
	competing.Key.PodUID = "another-pod"
	writes := make(chan error, 2)
	for _, candidate := range []ManifestBirth{birth, competing} {
		go func() { writes <- journal.recordManifestBirth(t.Context(), candidate) }()
	}
	first, second := <-writes, <-writes
	if (first == nil) == (second == nil) ||
		(first != nil && !errors.Is(first, ErrRuntimeUnavailable)) ||
		(second != nil && !errors.Is(second, ErrRuntimeUnavailable)) {
		t.Fatalf("conflicting writes = %v and %v", first, second)
	}
	winner, err := journal.ReadManifestBirth(t.Context(), birth.Key)
	if errors.Is(err, ErrRuntimeUnavailable) {
		winner, err = journal.ReadManifestBirth(t.Context(), competing.Key)
	}
	if err != nil || (winner != birth && winner != competing) {
		t.Fatalf("journal did not preserve one exact fact: %+v, %v", winner, err)
	}
	if err := journal.recordManifestBirth(t.Context(), winner); err != nil {
		t.Fatalf("exact retry did not return success: %v", err)
	}
	otherAttempt := winner.Key
	otherAttempt.Attempt++
	assertNoBirth(t, journal, otherAttempt)
	changed := winner
	changed.ManifestSize++
	if err := journal.recordManifestBirth(t.Context(), changed); !errors.Is(err, ErrRuntimeUnavailable) {
		t.Fatalf("changed descriptor accepted: %v", err)
	}
	if got, err := journal.ReadManifestBirth(t.Context(), winner.Key); err != nil || got != winner {
		t.Fatalf("conflict overwrote fact: %+v, %v", got, err)
	}

	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	assertNoBirth(t, journal, winner.Key)
	if err := journal.recordManifestBirth(t.Context(), winner); !errors.Is(err, ErrRuntimeUnavailable) {
		t.Fatalf("closed journal accepted a write: %v", err)
	}
	if _, err := os.Stat(filepath.Join(path, winner.Key.ContainerID+".json")); err != nil {
		t.Fatalf("history disappeared on Close: %v", err)
	}
	if reopened, err := OpenManifestBirthJournal(t.Context(), path, winner.Key.Scope, runtime); err == nil {
		_ = reopened.Close()
		t.Fatal("existing epoch could reopen after loss of the CREATE authority")
	}
	fresh, err := OpenManifestBirthJournal(t.Context(), privateBirthJournalDir(t), ManifestBirthScope{
		InstallationID: winner.Key.Scope.InstallationID, ClusterID: winner.Key.Scope.ClusterID, NodeUID: winner.Key.Scope.NodeUID,
		RuntimeEpoch: "new-epoch", RuntimeIncarnation: winner.Key.Scope.RuntimeIncarnation,
	}, runtime)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	oldFact := winner.Key
	oldFact.Scope = fresh.scope
	assertNoBirth(t, fresh, oldFact)
}

func TestManifestBirthJournalClosesOnUnsafeState(t *testing.T) {
	path, runtime, birth, listener := birthJournalFixture(t)
	if err := os.Chmod(path, 0750); err != nil {
		t.Fatal(err)
	}
	if unsafe, err := OpenManifestBirthJournal(t.Context(), path, birth.Key.Scope, runtime); !errors.Is(err, ErrRuntimeConfig) || unsafe != nil {
		t.Fatal("opened a directory shared with another group")
	}
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	journal, err := OpenManifestBirthJournal(t.Context(), path, birth.Key.Scope, runtime)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()

	file := filepath.Join(path, birth.Key.ContainerID+".json")
	outside := filepath.Join(t.TempDir(), "birth.json")
	raw, err := encodeBirthJournalRecord(birth)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outside, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, file); err != nil {
		t.Fatal(err)
	}
	assertNoBirth(t, journal, birth.Key)
	if err := journal.recordManifestBirth(t.Context(), birth); !errors.Is(err, ErrRuntimeUnavailable) {
		t.Fatalf("record reused a symlink: %v", err)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := journal.recordManifestBirth(t.Context(), birth); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0640); err != nil {
		t.Fatal(err)
	}
	assertNoBirth(t, journal, birth.Key)
	if err := os.Chmod(file, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, append(raw, ' '), 0600); err != nil {
		t.Fatal(err)
	}
	assertNoBirth(t, journal, birth.Key)
	if err := os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if restored, err := journal.ReadManifestBirth(t.Context(), birth.Key); err != nil || restored != birth {
		t.Fatalf("prepare runtime loss: %+v, %v", restored, err)
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	assertNoBirth(t, journal, birth.Key)
	if err := journal.recordManifestBirth(t.Context(), birth); !errors.Is(err, ErrRuntimeUnavailable) {
		t.Fatalf("accepted record after runtime socket loss: %v", err)
	}
}

func TestManifestBirthJournalClosesEpochWhenAFailedCommitLeavesAVisibleFile(t *testing.T) {
	path, runtime, birth, _ := birthJournalFixture(t)
	journal, err := OpenManifestBirthJournal(t.Context(), path, birth.Key.Scope, runtime)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	var writes int
	journal.writeRecord = func(dir *os.File, name string, raw []byte) error {
		writes++
		if err := publishBirthJournalFile(dir, name, raw); err != nil {
			t.Fatalf("could not prepare a visible but unconfirmed commit: %v", err)
		}
		return unix.EIO
	}
	if err := journal.recordManifestBirth(t.Context(), birth); !errors.Is(err, ErrRuntimeUnavailable) {
		t.Fatalf("ambiguous commit failure returned %v", err)
	}
	if _, err := os.Stat(filepath.Join(path, birth.Key.ContainerID+".json")); err != nil {
		t.Fatalf("expected a visible filename after the ambiguous rename: %v", err)
	}
	assertNoBirth(t, journal, birth.Key)
	if err := journal.recordManifestBirth(t.Context(), birth); !errors.Is(err, ErrRuntimeUnavailable) || writes != 1 {
		t.Fatalf("old epoch retried an ambiguous commit: %v, writes %d", err, writes)
	}
	if reopened, err := OpenManifestBirthJournal(t.Context(), path, birth.Key.Scope, runtime); err == nil {
		_ = reopened.Close()
		t.Fatal("reopened the epoch after a durability error")
	}
}

func assertNoBirth(t *testing.T, journal *ManifestBirthJournal, key ManifestBirthKey) {
	t.Helper()
	if result, err := journal.ReadManifestBirth(t.Context(), key); !errors.Is(err, ErrRuntimeUnavailable) || result != (ManifestBirth{}) {
		t.Fatalf("unavailable history returned %+v, %v", result, err)
	}
}

func birthJournalFixture(t *testing.T) (string, RuntimeConfig, ManifestBirth, net.Listener) {
	t.Helper()
	socket := filepath.Join(os.TempDir(), "iori-journal-"+uuid.NewString()[:12]+".sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		<-done
	})
	runtime := RuntimeConfig{Socket: socket, PeerUID: uint32(os.Geteuid()), Timeout: time.Second}
	incarnation, err := RuntimeIncarnation(t.Context(), runtime)
	if err != nil {
		t.Fatal(err)
	}
	birth := newManifestFixture().birth
	birth.Key.Scope.RuntimeIncarnation = incarnation
	return privateBirthJournalDir(t), runtime, birth, listener
}

func privateBirthJournalDir(t *testing.T) string {
	t.Helper()
	path, err := os.MkdirTemp("", "iori-birth-journal-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(path) })
	return path
}

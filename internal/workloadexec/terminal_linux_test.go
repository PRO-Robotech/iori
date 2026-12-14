// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadexec

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

func TestTerminalExecRequiresBothPinnedEventsAndCompleteWatch(t *testing.T) {
	launcher := execEvent{ordinal: 1, start: 10, at: 11, pid: 41, oldTID: 41,
		flags: readOnlyMount, file: fileIdentity{inode: 42, device: 43, mountID: 44}}
	app := execEvent{ordinal: 2, start: 10, at: 12, pid: 41, oldTID: 45,
		flags: readOnlyMount, file: fileIdentity{inode: 46, device: 47, mountID: 48}}
	complete := watch{Start: launcher.start, Ordinal: 2}
	for _, tc := range []struct {
		name       string
		mutate     func(*execEvent, *execEvent, *watch)
		wantRecord bool
	}{
		{name: "exact ordered pair", wantRecord: true},
		{name: "missing ring tail", mutate: func(_, app *execEvent, _ *watch) { *app = execEvent{} }},
		{name: "unread third exec", mutate: func(_, _ *execEvent, status *watch) { status.Ordinal = 3 }},
		{name: "record dropped", mutate: func(_, _ *execEvent, status *watch) { status.Drops++ }},
		{name: "task mismatch", mutate: func(_, _ *execEvent, status *watch) { status.Mismatches++ }},
		{name: "other lifetime", mutate: func(_, _ *execEvent, status *watch) { status.Start++ }},
		{name: "different launcher", mutate: func(launcher, _ *execEvent, _ *watch) { launcher.file.inode++ }},
		{name: "different application", mutate: func(_, app *execEvent, _ *watch) { app.file.mountID++ }},
		{name: "writable launcher", mutate: func(launcher, _ *execEvent, _ *watch) { launcher.flags = 0 }},
		{name: "writable application", mutate: func(_, app *execEvent, _ *watch) { app.flags = 0 }},
		{name: "unordered", mutate: func(launcher, app *execEvent, _ *watch) { app.at = launcher.at }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			task := enrolledTask{start: launcher.start, launcher: launcher.file, application: app.file,
				authorization: kubeobserve.ExecStartAuthorization{TerminalOutcome: make(chan bool)}}
			first, second, status := launcher, app, complete
			if tc.mutate != nil {
				tc.mutate(&first, &second, &status)
			}
			task.acceptExec(first)
			if second.ordinal > 0 {
				task.acceptExec(second)
			}
			if got := task.completedExec(status); got != tc.wantRecord {
				t.Fatalf("eligible for a terminal proof = %v, want %v", got, tc.wantRecord)
			}
			if tc.wantRecord && (task.launcherEvent != launcher || task.applicationEvent != app ||
				task.applicationEvent.proofEvent().FormerHostTID != app.oldTID) {
				t.Fatalf("observer did not retain both full events: %+v, %+v", task.launcherEvent, task.applicationEvent)
			}
		})
	}
}

type terminalTestJournal struct {
	record func(context.Context, kubeobserve.TerminalContainerExec) error
}

func (j terminalTestJournal) RecordTerminalContainerExec(ctx context.Context, fact kubeobserve.TerminalContainerExec) error {
	return j.record(ctx, fact)
}

func (j terminalTestJournal) ReadTerminalContainerExec(context.Context, kubeobserve.ManifestBirthKey) (kubeobserve.TerminalContainerExec, error) {
	return kubeobserve.TerminalContainerExec{}, kubeobserve.ErrRuntimeUnavailable
}

func TestTerminalExecQueueSeparatesPendingRejectedAndAcceptedStarts(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	writes := make(chan kubeobserve.UID, 4)
	stream := newTerminalStream(terminalTestJournal{record: func(_ context.Context, fact kubeobserve.TerminalContainerExec) error {
		writes <- fact.JobUID
		return nil
	}})
	go stream.write(ctx)
	pending, rejected, accepted := make(chan bool, 1), make(chan bool, 1), make(chan bool, 1)
	stream.enqueue(ctx, kubeobserve.TerminalContainerExec{JobUID: "pending"}, pending)
	stream.enqueue(ctx, kubeobserve.TerminalContainerExec{JobUID: "missing"}, nil)
	stream.enqueue(ctx, kubeobserve.TerminalContainerExec{JobUID: "rejected"}, rejected)
	stream.enqueue(ctx, kubeobserve.TerminalContainerExec{JobUID: "accepted"}, accepted)
	rejected <- false
	accepted <- true
	require := func(want kubeobserve.UID) {
		t.Helper()
		select {
		case got := <-writes:
			if got != want {
				t.Fatalf("recorded %q, wanted %q", got, want)
			}
		case <-ctx.Done():
			t.Fatalf("record %q never reached the journal", want)
		}
	}
	require("accepted")
	pending <- true
	require("pending")
}

func TestTerminalExecJournalFailureRetiresOnlyTerminalObservation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	writing := make(chan struct{})
	o := &Observer{active: ctx}
	o.terminal = newTerminalStream(terminalTestJournal{record: func(_ context.Context, _ kubeobserve.TerminalContainerExec) error {
		if !o.mu.TryLock() {
			t.Error("terminal disk processing held the live observer lock")
		} else {
			o.mu.Unlock()
		}
		close(writing)
		return kubeobserve.ErrRuntimeUnavailable
	}})
	go o.terminal.write(ctx)
	outcome := make(chan bool, 1)
	outcome <- true
	o.terminal.enqueue(ctx, kubeobserve.TerminalContainerExec{}, outcome)
	select {
	case <-writing:
	case <-ctx.Done():
		t.Fatal("terminal write never ran")
	}
	select {
	case <-o.terminal.failed:
		if o.failure != nil || o.closed || ctx.Err() != nil {
			t.Fatal("terminal write retired the live observer")
		}
	case <-ctx.Done():
		t.Fatal("terminal stream remained available after the write failed")
	}
}

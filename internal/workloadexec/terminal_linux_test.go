// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadexec

import "testing"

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
			task := enrolledTask{start: launcher.start, launcher: launcher.file, application: app.file}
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

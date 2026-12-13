// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadexec

import (
	"context"

	"golang.org/x/sys/unix"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

// ReadTerminalContainerExec serves persisted evidence independently of the
// old task's descriptors, while this observation epoch remains active.
func (o *Observer) ReadTerminalContainerExec(ctx context.Context, key kubeobserve.ManifestBirthKey) (kubeobserve.TerminalContainerExec, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed || o.failure != nil || o.active == nil || o.active.Err() != nil || ctx.Err() != nil {
		return kubeobserve.TerminalContainerExec{}, kubeobserve.ErrRuntimeUnavailable
	}
	proof, err := o.terminal.ReadTerminalContainerExec(ctx, key)
	if ctx.Err() != nil || o.active.Err() != nil {
		return kubeobserve.TerminalContainerExec{}, kubeobserve.ErrRuntimeUnavailable
	}
	return proof, err
}

// finishExited is called with the observer lock after pidfd group exit and
// validation that the kernel watch is complete and its ring tail consumed.
func (o *Observer) finishExited(pid uint32, task *enrolledTask, status watch) error {
	if task.completedExec(status) {
		var observed unix.Timespec
		if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &observed); err != nil {
			return err
		}
		proof := kubeobserve.TerminalContainerExec{
			Birth: task.birth, Exec: task.exec, LauncherEvent: task.launcherEvent.proofEvent(),
			ApplicationEvent: task.applicationEvent.proofEvent(), ExitObservedBootNS: observed.Nano(),
		}
		if err := o.terminal.RecordTerminalContainerExec(o.active, proof); err != nil {
			return err
		}
		// Keep the observer write/read gate closed until removal. A changed
		// watch during the commit retires the observation epoch.
		if confirmed, err := o.watchStatus(pid, task); err != nil || confirmed != status {
			return kubeobserve.ErrRuntimeUnavailable
		}
	}
	return o.remove(pid, task)
}

func (task *enrolledTask) completedExec(status watch) bool {
	return status.Start == task.start && status.Ordinal == 2 && status.Drops == 0 && status.Mismatches == 0 &&
		task.ordinal == status.Ordinal && task.launcherEvent.ordinal == 1 && task.applicationEvent.ordinal == 2
}

func (e execEvent) proofEvent() kubeobserve.ContainerExecEvent {
	return kubeobserve.ContainerExecEvent{
		Ordinal: e.ordinal, ExecBootNS: int64(e.at), ProcessStartBootNS: int64(e.start), HostPID: e.pid, FormerHostTID: e.oldTID,
		Inode: e.file.inode, Device: e.file.device, MountFlags: e.flags, MountID: e.file.mountID,
	}
}

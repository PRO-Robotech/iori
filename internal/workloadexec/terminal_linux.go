// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadexec

import (
	"context"
	"log/slog"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

// terminalStream keeps pending Start verdicts and terminal journal I/O off
// the hook, the live observer lock and the CRI lifecycle lock.
type terminalStream struct {
	journal     TerminalJournal
	failed      chan struct{}
	failOnce    sync.Once
	outstanding chan struct{}
	ready       chan kubeobserve.TerminalContainerExec
}

func newTerminalStream(journal TerminalJournal) *terminalStream {
	if journal == nil {
		return nil
	}
	return &terminalStream{
		journal: journal, failed: make(chan struct{}),
		outstanding: make(chan struct{}, maxTasks), ready: make(chan kubeobserve.TerminalContainerExec, maxTasks),
	}
}

func (s *terminalStream) retire(ctx context.Context, err error) {
	s.failOnce.Do(func() {
		close(s.failed)
		go slog.WarnContext(ctx, "terminal Job exec observation retired", "error", err)
	})
}

func (s *terminalStream) enqueue(ctx context.Context, proof kubeobserve.TerminalContainerExec, outcome <-chan bool) {
	if !s.available(ctx) || outcome == nil {
		return
	}
	select {
	case s.outstanding <- struct{}{}:
	default:
		s.retire(ctx, kubeobserve.ErrRuntimeUnavailable)
		return
	}
	go func() {
		select {
		case accepted := <-outcome:
			if accepted {
				select {
				case s.ready <- proof:
					return
				case <-s.failed:
				case <-ctx.Done():
				}
			}
		case <-s.failed:
		case <-ctx.Done():
		}
		<-s.outstanding
	}()
}

func (s *terminalStream) write(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.failed:
			return
		case proof := <-s.ready:
			if !s.available(ctx) {
				return
			}
			err := s.journal.RecordTerminalContainerExec(ctx, proof)
			<-s.outstanding
			if err != nil {
				s.retire(ctx, err)
				return
			}
		}
	}
}

func (s *terminalStream) available(ctx context.Context) bool {
	select {
	case <-s.failed:
		return false
	default:
		return ctx.Err() == nil
	}
}

// ReadTerminalContainerExec serves the persisted evidence independently of
// the old task's descriptors while both observation streams stay current.
func (o *Observer) ReadTerminalContainerExec(ctx context.Context, key kubeobserve.ManifestBirthKey) (kubeobserve.TerminalContainerExec, error) {
	if !o.terminalAvailable(ctx) {
		return kubeobserve.TerminalContainerExec{}, kubeobserve.ErrRuntimeUnavailable
	}
	proof, err := o.terminal.journal.ReadTerminalContainerExec(ctx, key)
	if !o.terminalAvailable(ctx) {
		return kubeobserve.TerminalContainerExec{}, kubeobserve.ErrRuntimeUnavailable
	}
	return proof, err
}

func (o *Observer) terminalAvailable(ctx context.Context) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.terminal != nil && !o.closed && o.failure == nil && o.active != nil &&
		o.active.Err() == nil && o.terminal.available(ctx)
}

// finishExited follows pidfd group exit and a complete, drained kernel watch.
// Removing the watch before dispatch releases the slot for the next task.
func (o *Observer) finishExited(pid uint32, task *enrolledTask, status watch) error {
	if o.terminal == nil || task.authorization.JobUID == "" || task.files.prepare.Marker.ReceiptDigest == "" || !task.completedExec(status) {
		return o.remove(pid, task)
	}
	exited, pollErr := task.files.exited()
	if err := o.remove(pid, task); err != nil {
		return err
	}
	if pollErr != nil || !exited {
		o.terminal.retire(o.active, kubeobserve.ErrRuntimeUnavailable)
		return nil
	}
	var observed unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &observed); err != nil {
		o.terminal.retire(o.active, err)
		return nil
	}
	proof := kubeobserve.TerminalContainerExec{
		JobUID: task.authorization.JobUID, Birth: task.authorization.Birth, Exec: task.exec, Prepare: task.files.prepare,
		LauncherEvent: task.launcherEvent.proofEvent(), ApplicationEvent: task.applicationEvent.proofEvent(),
		ExitObservedBootNS: observed.Nano(),
	}
	o.terminal.enqueue(o.active, proof, task.authorization.TerminalOutcome)
	return nil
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

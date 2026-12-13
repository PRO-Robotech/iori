// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package workloadexec records kernel exec facts for an authorized CREATE.
package workloadexec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/google/uuid"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sys/unix"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

const maxTasks = 64 // exec_watch max_entries in the embedded program

var errObserverClosed = errors.New("exec observer is closed")

type Config struct {
	Socket         string
	BundleRoot     string
	LauncherSHA256 string
	Applications   map[string]Application
}

type Application struct {
	Path   string // absolute regular ELF path on the image root mount
	SHA256 string
}

type enrolledTask struct {
	files                 pinnedTask
	launcher, application fileIdentity
	start, ordinal        uint64
	exec                  kubeobserve.ContainerExec
	authorization         kubeobserve.ExecStartAuthorization
	launcherEvent         execEvent
	applicationEvent      execEvent
}

type TerminalJournal interface {
	kubeobserve.TerminalContainerExecHistory
	RecordTerminalContainerExec(context.Context, kubeobserve.TerminalContainerExec) error
}

type Observer struct {
	config    Config
	bootID    string
	authorize func(context.Context, string, string, kubeobserve.UID) (kubeobserve.ExecStartAuthorization, error)
	kernel    *kernel
	listener  *net.UnixListener
	terminal  *terminalStream

	mu      sync.Mutex
	conn    *net.UnixConn
	active  context.Context
	closed  bool
	failure error
	tasks   map[uint32]*enrolledTask
	byKey   map[kubeobserve.ManifestBirthKey]uint32
}

// Open attaches the observer and creates the root-only hook socket. The
// authorizer must bind registration to the pending managed Start and return its
// exact CREATE receipt.
func Open(ctx context.Context, cfg Config,
	authorize func(context.Context, string, string, kubeobserve.UID) (kubeobserve.ExecStartAuthorization, error),
	terminal TerminalJournal,
) (*Observer, error) {
	if runtime.GOARCH != "amd64" {
		return nil, errors.New("the exec observer requires Linux amd64")
	}
	if os.Geteuid() != 0 || authorize == nil || !validSocket(cfg.Socket) ||
		!absolutePath(cfg.BundleRoot) || !hexDigest.MatchString(cfg.LauncherSHA256) || len(cfg.Applications) == 0 {
		return nil, errors.New("invalid exec observer configuration")
	}
	cfg.Applications = maps.Clone(cfg.Applications)
	for image, app := range cfg.Applications {
		if _, err := spec.ParseImage(image); err != nil || !hexDigest.MatchString(app.SHA256) ||
			!absolutePath(app.Path) || app.Path == launcherPath {
			return nil, errors.New("invalid exec observer application pin")
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	raw, err := trustedfile.Read("/proc/sys/kernel/random/boot_id", 64, false)
	if err != nil {
		return nil, fmt.Errorf("read exec observer node boot identity: %w", err)
	}
	bootID := strings.TrimSpace(string(raw))
	if id, err := uuid.Parse(bootID); err != nil || id == uuid.Nil || id.String() != bootID {
		return nil, errors.New("invalid exec observer node boot identity")
	}
	kernel, err := loadKernel()
	if err != nil {
		return nil, err
	}
	listener, err := listenPrivate(cfg.Socket)
	if err != nil {
		_ = kernel.close()
		return nil, fmt.Errorf("listen for exec registrations: %w", err)
	}
	if err := ctx.Err(); err != nil {
		_ = listener.Close()
		_ = kernel.close()
		return nil, err
	}
	return &Observer{config: cfg, bootID: bootID, authorize: authorize, kernel: kernel, listener: listener, terminal: newTerminalStream(terminal),
		tasks: make(map[uint32]*enrolledTask), byKey: make(map[kubeobserve.ManifestBirthKey]uint32)}, nil
}

// Serve services the installed hook and consumes kernel records in order.
// A source failure closes the observer epoch and invalidates its facts.
func (o *Observer) Serve(ctx context.Context) error {
	o.mu.Lock()
	if o.closed || o.active != nil {
		o.mu.Unlock()
		return errors.New("exec observer cannot be served")
	}
	group, active := errgroup.WithContext(ctx)
	o.active = active
	o.mu.Unlock()

	group.Go(func() error { return o.accept(active) })
	group.Go(o.collect)
	group.Go(func() error { return o.reap(active) })
	if o.terminal != nil {
		group.Go(func() error {
			o.terminal.write(active)
			return nil
		})
	}
	group.Go(func() error {
		<-active.Done()
		return o.Close()
	})
	err := group.Wait()
	if ctx.Err() != nil || errors.Is(err, errObserverClosed) {
		return nil
	}
	return err
}

// Close interrupts the source readers and closes the entire observation epoch.
func (o *Observer) Close() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return nil
	}
	o.closed = true
	if o.conn != nil {
		_ = o.conn.Close()
	}
	err := errors.Join(o.listener.Close(), o.kernel.close())
	for _, task := range o.tasks {
		err = errors.Join(err, task.files.close())
	}
	clear(o.tasks)
	clear(o.byKey)
	return err
}

func (o *Observer) accept(ctx context.Context) error {
	for {
		conn, err := o.listener.AcceptUnix()
		if errors.Is(err, net.ErrClosed) {
			return errObserverClosed
		}
		if err != nil {
			return o.fail(err)
		}
		o.mu.Lock()
		if o.closed {
			o.mu.Unlock()
			_ = conn.Close()
			return errObserverClosed
		}
		o.conn = conn
		o.mu.Unlock()

		err = o.register(ctx, conn)
		_ = conn.Close()
		if err != nil {
			slog.DebugContext(ctx, "workload exec registration refused", "error", err)
		}
		o.mu.Lock()
		o.conn = nil
		o.mu.Unlock()
	}
}

func (o *Observer) register(ctx context.Context, conn *net.UnixConn) error {
	ctx, cancel := context.WithTimeout(ctx, registrationLimit)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	if err := requireRootPeer(conn); err != nil {
		return err
	}
	var body [maxRegistration]byte
	n, _, flags, _, err := conn.ReadMsgUnix(body[:], nil)
	var request registration
	if err != nil || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 ||
		json.Unmarshal(body[:n], &request) != nil || !request.valid() {
		return errors.New("invalid workload exec registration")
	}
	authorization, err := o.authorize(ctx, request.ContainerID, request.SandboxID, request.PodUID)
	birth := authorization.Birth
	if err != nil || birth.Key.ContainerID != request.ContainerID || birth.Key.SandboxID != request.SandboxID ||
		birth.Key.PodUID != request.PodUID || birth.Key.ContainerName != "app" {
		return errors.New("registration lacks an exact pending CREATE")
	}
	app, ok := o.config.Applications[birth.ImageReference]
	if !ok {
		return errors.New("registered CREATE has no application executable pin")
	}
	files, err := pinTask(o.config.BundleRoot, request, app, o.config.LauncherSHA256, authorization)
	if err != nil {
		return fmt.Errorf("pin workload exec files: %w", err)
	}
	kept := false
	defer func() {
		if !kept {
			_ = files.close()
		}
	}()

	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed || o.failure != nil || ctx.Err() != nil {
		return errObserverClosed
	}
	pid := request.HostPID
	if o.tasks[pid] != nil || len(o.tasks) >= maxTasks {
		if err := o.sweep(); err != nil {
			return err
		}
	}
	if o.tasks[pid] != nil || o.byKey[birth.Key] != 0 || len(o.tasks) >= maxTasks {
		return errors.New("workload exec registration already present or at capacity")
	}
	start, err := o.kernel.birthTime(pid)
	if err != nil || start > math.MaxInt64 {
		return errors.New("cannot identify exact workload init birth")
	}
	launcher, err := o.kernel.fileIdentity(files.launcher)
	if err != nil {
		return fmt.Errorf("corroborate launcher identity: %w", err)
	}
	application, err := o.kernel.fileIdentity(files.application)
	if err != nil {
		return fmt.Errorf("corroborate application identity: %w", err)
	}
	if launcher.mountID == files.rootMountID || application.mountID != files.rootMountID || launcher == application {
		return errors.New("unexpected launcher or application mount identity")
	}
	if live, err := files.alive(); err != nil || !live || ctx.Err() != nil {
		return errors.New("workload init disappeared before watch")
	}
	if err := o.kernel.watch.Update(pid, watch{Start: start}, ebpf.UpdateNoExist); err != nil {
		return fmt.Errorf("arm workload exec observation: %w", err)
	}
	task := &enrolledTask{files: files, launcher: launcher, application: application, start: start, authorization: authorization,
		exec: kubeobserve.ContainerExec{Key: birth.Key, HostPID: pid, BootID: o.bootID,
			LauncherSHA256: o.config.LauncherSHA256, ApplicationSHA256: app.SHA256, ProcessStartBootNS: int64(start)}}
	o.tasks[pid] = task
	o.byKey[birth.Key] = pid
	kept = true
	if n, err := conn.Write([]byte("ok")); err != nil || n != 2 {
		if err := o.remove(pid, task); err != nil {
			o.failure = err
		}
		return errors.New("workload exec ACK could not be delivered")
	}
	return nil
}

func (o *Observer) collect() error {
	for {
		record, err := o.kernel.ring.Read()
		if errors.Is(err, os.ErrClosed) {
			return errObserverClosed
		}
		if err != nil {
			return o.fail(err)
		}
		event, err := decodeExec(record.RawSample)
		if err != nil {
			return o.fail(err)
		}
		if err := o.consume(event); err != nil {
			return err
		}
	}
}

func (o *Observer) fail(err error) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.failure == nil {
		o.failure = err
	}
	return o.failure
}

func (o *Observer) consume(event execEvent) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return errObserverClosed
	}
	task := o.tasks[event.pid]
	if task == nil || event.start != task.start || event.at < task.start || event.at > math.MaxInt64 ||
		event.oldTID == 0 || event.ordinal != task.ordinal+1 {
		o.failure = errors.New("kernel exec record lost exact task or sequence")
		return o.failure
	}
	status, err := o.watchStatus(event.pid, task)
	if err != nil || status.Ordinal < event.ordinal {
		o.failure = errors.New("kernel exec watch lost continuity")
		return o.failure
	}
	task.acceptExec(event)
	return nil
}

func (task *enrolledTask) acceptExec(event execEvent) {
	task.ordinal = event.ordinal
	if event.flags&readOnlyMount == 0 {
		return
	}
	switch event.ordinal {
	case 1:
		if event.file == task.launcher {
			task.exec.LauncherExecBootNS = int64(event.at)
			if task.authorization.TerminalOutcome != nil {
				task.launcherEvent = event
			}
		}
	case 2:
		if event.file == task.application && task.exec.LauncherExecBootNS > 0 && int64(event.at) > task.exec.LauncherExecBootNS {
			task.exec.ApplicationExecBootNS = int64(event.at)
			if task.authorization.TerminalOutcome != nil {
				task.applicationEvent = event
			}
		}
	}
}

// ReadContainerExec reads one completed launch while the exact pidfd is alive
// and the BPF watch still contains exactly the two accepted executions.
func (o *Observer) ReadContainerExec(ctx context.Context, key kubeobserve.ManifestBirthKey) (kubeobserve.ContainerExec, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	pid := o.byKey[key]
	task := o.tasks[pid]
	if o.closed || o.failure != nil || ctx.Err() != nil || task == nil || o.active.Err() != nil {
		return kubeobserve.ContainerExec{}, kubeobserve.ErrRuntimeUnavailable
	}
	status, err := o.watchStatus(pid, task)
	if err != nil {
		o.failure = err
		return kubeobserve.ContainerExec{}, kubeobserve.ErrRuntimeUnavailable
	}
	if status.Ordinal != 2 || task.ordinal != 2 || task.exec.ApplicationExecBootNS == 0 {
		return kubeobserve.ContainerExec{}, kubeobserve.ErrRuntimeUnavailable
	}
	if live, err := task.files.alive(); err != nil || !live || ctx.Err() != nil || o.active.Err() != nil {
		return kubeobserve.ContainerExec{}, kubeobserve.ErrRuntimeUnavailable
	}
	return task.exec, nil
}

func (o *Observer) watchStatus(pid uint32, task *enrolledTask) (watch, error) {
	var status watch
	if err := o.kernel.watch.Lookup(pid, &status); err != nil || status.Start != task.start ||
		status.Ordinal < task.ordinal || status.Drops != 0 || status.Mismatches != 0 {
		return watch{}, errors.New("exec watch lost kernel continuity")
	}
	return status, nil
}

func (o *Observer) reap(ctx context.Context) error {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := o.reapExited(); err != nil {
				return err
			}
		}
	}
}

func (o *Observer) reapExited() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return errObserverClosed
	}
	if o.failure != nil {
		return o.failure
	}
	return o.sweep()
}

func (o *Observer) sweep() error {
	for pid, task := range o.tasks {
		live, err := task.files.alive()
		if err != nil {
			o.failure = err
			return err
		}
		status, err := o.watchStatus(pid, task)
		if err != nil {
			o.failure = err
			return err
		}
		// After a group exit, leave its map entry until the ring tail has
		// been processed. A new lifetime cannot take over this slot early.
		if !live && status.Ordinal == task.ordinal {
			if err := o.finishExited(pid, task, status); err != nil {
				o.failure = err
				return err
			}
		}
	}
	return nil
}

func (o *Observer) remove(pid uint32, task *enrolledTask) error {
	err := o.kernel.watch.Delete(pid)
	delete(o.tasks, pid)
	delete(o.byKey, task.exec.Key)
	return errors.Join(err, task.files.close())
}

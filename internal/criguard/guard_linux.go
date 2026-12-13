// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package criguard

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	tasks "github.com/containerd/containerd/api/services/tasks/v1"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

const maxMessage = 16 << 20

var ErrEpochRetired = errors.New("CRI guard epoch retired; start a fresh private runtime")

type CreatePolicy interface {
	ResolveCreate(context.Context, *cri.CreateContainerRequest, *cri.PodSandboxMetadata) (CreateDecision, error)
}

type Config struct {
	Runtime          kubeobserve.RuntimeConfig
	Scope            kubeobserve.ManifestBirthScope
	JournalDirectory string // Durable, private state root for this runtime installation.
	PodPolicy        CreatePolicy
	MutationTimeout  time.Duration
	ExecRuntimeClass string              // Optional Kubernetes RuntimeClass with the installed exec hook.
	JobPodCgroup     *JobPodCgroupConfig // Nil keeps cgroup observation disabled.
}

// Guard is the trusted node's single typed CRI v1 frontend. All backend
// metadata writers must use this frontend or be part of the installed stock
// runtime. The runtime socket itself is never served to the Kubernetes client.
type Guard struct {
	cri.UnimplementedRuntimeServiceServer
	cfg        Config
	ctx        context.Context
	cancel     context.CancelFunc
	failed     atomic.Bool
	closeOnce  sync.Once
	closeErr   error
	server     *grpc.Server
	connection *grpc.ClientConn
	backend    *os.File
	runtime    cri.RuntimeServiceClient
	images     cri.ImageServiceClient
	tasks      tasks.TasksClient
	metadata   *kubeobserve.ContainerdMetadataReader
	journal    *kubeobserve.ManifestBirthJournal
	lifecycle  chan struct{}
	starts     map[string]startGrant
	execMu     sync.Mutex // The hook calls into this slot while the lifecycle is held by Start.
	execStart  *pendingExecStart
	// The mutation holds lifecycle from the pending Start through settlement.
	terminalStartOutcome chan bool

	jobPodCgroups *jobPodCgroups
}

func New(ctx context.Context, config Config) (*Guard, error) {
	if config.PodPolicy == nil || config.MutationTimeout < config.Runtime.Timeout || config.MutationTimeout > 10*time.Minute ||
		config.Runtime.Timeout <= 0 || config.Runtime.Timeout > 30*time.Second || config.Scope.RuntimeIncarnation == "" ||
		(config.ExecRuntimeClass != "" && !policyDNSName(config.ExecRuntimeClass)) {
		return nil, ErrConfiguration
	}
	backend, err := lockPrivateBackend(config.Runtime.Socket, config.Runtime.PeerUID)
	if err != nil {
		return nil, err
	}
	accepted := false
	defer func() {
		if !accepted {
			_ = backend.Close()
		}
	}()
	if config.Runtime.Incarnation != "" && config.Runtime.Incarnation != config.Scope.RuntimeIncarnation {
		return nil, ErrConfiguration
	}
	config.Runtime.Incarnation = config.Scope.RuntimeIncarnation
	ctx, cancel := context.WithTimeout(ctx, config.Runtime.Timeout)
	defer cancel()
	incarnation, err := kubeobserve.RuntimeIncarnation(ctx, config.Runtime)
	if err != nil {
		return nil, err
	}
	jobPods, err := openJobPodCgroups(config)
	if err != nil {
		return nil, err
	}
	defer func() {
		if !accepted && jobPods != nil {
			_ = jobPods.tree.Close()
		}
	}()
	metadata, err := kubeobserve.NewContainerdMetadataReader(config.Runtime)
	if err != nil {
		return nil, err
	}
	journal, err := openEpoch(ctx, config, backend, incarnation)
	if err != nil {
		_ = metadata.Close()
		return nil, err
	}
	upstream, err := grpc.NewClient("passthrough:///iori-cri-guard-backend", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDisableRetry(), grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return kubeobserve.DialPinnedRuntime(ctx, config.Runtime)
		}), grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxMessage), grpc.MaxCallSendMsgSize(maxMessage)))
	if err != nil {
		_ = errors.Join(journal.Close(), metadata.Close())
		return nil, err
	}
	life, stop := context.WithCancel(context.Background())
	g := &Guard{cfg: config, ctx: life, cancel: stop, connection: upstream, backend: backend, metadata: metadata, journal: journal, jobPodCgroups: jobPods,
		runtime: cri.NewRuntimeServiceClient(upstream), images: cri.NewImageServiceClient(upstream), tasks: tasks.NewTasksClient(upstream),
		lifecycle: make(chan struct{}, 1), starts: make(map[string]startGrant)}
	g.server = grpc.NewServer(grpc.MaxRecvMsgSize(maxMessage), grpc.MaxSendMsgSize(maxMessage), grpc.UnaryInterceptor(g.forward))
	cri.RegisterRuntimeServiceServer(g.server, g)
	cri.RegisterImageServiceServer(g.server, &cri.UnimplementedImageServiceServer{})
	accepted = true
	return g, nil
}

func openEpoch(ctx context.Context, config Config, backend *os.File, incarnation string) (*kubeobserve.ManifestBirthJournal, error) {
	root, err := privateDirectory(config.JournalDirectory)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	// A process lost during an upstream mutation cannot prove that containerd
	// finished it. Consume the incarnation in the directory of its private
	// socket as well as in the local journal, even if the state root changes.
	if err := claimEpoch(backend, ".iori-guard-epoch-"+incarnation); err != nil {
		return nil, err
	}
	if err := claimEpoch(root, incarnation); err != nil {
		return nil, err
	}
	return kubeobserve.OpenManifestBirthJournal(ctx, filepath.Join(config.JournalDirectory, incarnation), config.Scope, config.Runtime)
}

func claimEpoch(dir *os.File, name string) error {
	if err := unix.Mkdirat(int(dir.Fd()), name, 0700); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return ErrEpochRetired
		}
		return err
	}
	return dir.Sync()
}

func (g *Guard) History() (kubeobserve.ManifestBirthScope, kubeobserve.ManifestBirthHistory) {
	return g.cfg.Scope, g
}

func (g *Guard) ReadManifestBirth(ctx context.Context, key kubeobserve.ManifestBirthKey) (kubeobserve.ManifestBirth, error) {
	if g.ctx.Err() != nil || g.failed.Load() {
		return kubeobserve.ManifestBirth{}, kubeobserve.ErrRuntimeUnavailable
	}
	birth, err := g.journal.ReadManifestBirth(ctx, key)
	if g.ctx.Err() != nil || g.failed.Load() {
		return kubeobserve.ManifestBirth{}, kubeobserve.ErrRuntimeUnavailable
	}
	return birth, err
}

func (g *Guard) Serve(listener net.Listener) error {
	if _, ok := listener.(*uidListener); !ok {
		return ErrConfiguration
	}
	go func() {
		<-g.ctx.Done()
		g.server.Stop()
	}()
	err := g.server.Serve(listener)
	g.cancel()
	if g.failed.Load() {
		return ErrEpochRetired
	}
	return err
}

func (g *Guard) Close() error {
	g.closeOnce.Do(func() {
		g.cancel()
		g.server.Stop()
		g.closeErr = errors.Join(g.closeJobPodCgroups(), g.journal.Close(), g.metadata.Close(), g.connection.Close(), g.backend.Close())
	})
	return g.closeErr
}

func (g *Guard) retire() {
	if g.failed.CompareAndSwap(false, true) {
		_ = g.journal.Close()
		g.cancel()
	}
}

func (g *Guard) current(ctx context.Context) bool {
	if ctx.Err() != nil || g.ctx.Err() != nil || g.failed.Load() || !g.journal.Active() {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, g.cfg.Runtime.Timeout)
	defer cancel()
	_, err := kubeobserve.RuntimeIncarnation(ctx, g.cfg.Runtime)
	return err == nil
}

func (g *Guard) withLifecycle(ctx context.Context, budget time.Duration, op func(context.Context) (any, error)) (any, error) {
	return g.withLifecycleObservation(ctx, budget, op, nil)
}

func (g *Guard) withLifecycleObservation(ctx context.Context, budget time.Duration, op func(context.Context) (any, error),
	observation *lifecycleObservation,
) (any, error) {
	select {
	case <-g.ctx.Done():
		return nil, status.Error(codes.Unavailable, "CRI guard epoch unavailable")
	case <-ctx.Done():
		return nil, status.FromContextError(ctx.Err()).Err()
	case g.lifecycle <- struct{}{}:
		defer func() { <-g.lifecycle }()
	}
	if ctx.Err() != nil {
		return nil, status.FromContextError(ctx.Err()).Err()
	}
	// Observations use separate budgets on the same lifecycle cut. A
	// failed observation cannot consume the backend mutation's deadline.
	observed := false
	if observation != nil {
		before, cancel := context.WithTimeout(ctx, g.cfg.Runtime.Timeout)
		stopOnGuardClose := context.AfterFunc(g.ctx, cancel)
		observed = observation.before(before)
		stopOnGuardClose()
		cancel()
		if observed && ctx.Err() != nil {
			return nil, status.FromContextError(ctx.Err()).Err()
		}
	}
	// Complete or retire a dispatched mutation even if kubelet loses its
	// response. Its cancellation must not release this guard prematurely.
	work, cancel := context.WithTimeout(g.ctx, budget)
	defer cancel()
	if !g.current(work) {
		g.retire()
		return nil, status.Error(codes.Unavailable, "private CRI runtime unavailable")
	}
	result, err := op(work)
	if !g.current(work) {
		g.settleTerminalStart(false)
		g.retire()
		return nil, status.Error(codes.Unavailable, "CRI guard epoch unavailable")
	}
	g.settleTerminalStart(err == nil)
	if observed {
		after, cancel := context.WithTimeout(g.ctx, g.cfg.Runtime.Timeout)
		observation.after(after, result, err)
		cancel()
	}
	return result, err
}

func (g *Guard) settleTerminalStart(accepted bool) {
	if outcome := g.terminalStartOutcome; outcome != nil {
		g.terminalStartOutcome = nil
		outcome <- accepted
		close(outcome)
	}
}

func mutate[Request any, Response any](ctx context.Context, g *Guard, request *Request,
	call func(context.Context, *Request, ...grpc.CallOption) (*Response, error),
) (*Response, error) {
	result, err := call(ctx, request)
	switch status.Code(err) {
	case codes.OK, codes.InvalidArgument, codes.NotFound, codes.AlreadyExists, codes.PermissionDenied,
		codes.FailedPrecondition, codes.OutOfRange, codes.Unimplemented, codes.Unauthenticated:
		return result, err
	default:
		g.retire()
		return nil, status.Error(codes.Unavailable, "private CRI mutation no longer has a confirmed outcome")
	}
}

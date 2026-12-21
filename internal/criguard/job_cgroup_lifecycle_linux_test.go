// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package criguard

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

func TestGuardReadsJobPodCgroupAfterEnrolledNativeStop(t *testing.T) {
	f := newJobPodCgroupFixture(t, "", nil)
	f.runAndStop(t, func() {
		f.requireUnavailable(t)
		want := []string{policyTestNodePath, policyTestNamespacePath, policyTestPodPath, f.policy.jobPath,
			policyTestNamespacePath, policyTestNodePath}
		if got := f.policy.paths(); !slices.Equal(got, want) {
			t.Fatalf("Run returned without the exact Kubernetes identity checks: %v, want %v", got, want)
		}
	})
	f.readState(t, JobPodCgroupPopulated)
	f.requireNoStopSample(t)
	writePodCgroupFixture(t, f.events, "populated 0\nfrozen 0\n")
	f.readState(t, JobPodCgroupEmpty)
	f.requireNoStopSample(t)

	wrong := f.key
	wrong.JobUID = "another-job"
	if got, err := f.guard.ReadJobPodCgroup(f.ctx, wrong); !errors.Is(err, kubeobserve.ErrRuntimeUnavailable) ||
		got != (JobPodCgroupObservation{}) {
		t.Fatalf("other Job read = %+v, %v", got, err)
	}

	dir := filepath.Dir(f.events)
	if err := os.Rename(dir, dir+".old"); err != nil {
		t.Fatal(err)
	}
	writePodCgroupFixture(t, f.events, "populated 0\n")
	f.requireUnavailable(t)
	if _, err := f.runtime.RemovePodSandbox(f.ctx, &cri.RemovePodSandboxRequest{PodSandboxId: f.key.SandboxID}); err != nil {
		t.Fatal(err)
	}
	f.requireUnavailable(t)
	_, err := f.guard.withLifecycle(f.ctx, f.config.MutationTimeout, func(context.Context) (any, error) {
		if len(f.guard.jobPodCgroups.records) != 0 {
			t.Fatal("Remove left descriptors in the cgroup witness set")
		}
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestGuardPersistsExactEmptyJobPodCgroupSampleBeforeSandboxRemoval(t *testing.T) {
	f := newJobPodCgroupFixture(t, "drain-on-stop", nil)
	f.runAndStop(t, func() {
		f.requireNoStopSample(t)
	})
	first, err := kubeobserve.ReadJobPodCgroupStopSample(f.ctx, f.config.JournalDirectory, f.key)
	if err != nil || first.Key != f.key || first.SampledAt.IsZero() ||
		first.SandboxCreatedAt.UnixNano() != f.upstream.createdAt.Load() || first.SandboxAttempt != f.run.Config.Metadata.Attempt {
		t.Fatalf("Stop did not persist its exact cgroup sample: %+v, %v", first, err)
	}
	if reply, err := f.runtime.StopPodSandbox(f.ctx, &cri.StopPodSandboxRequest{PodSandboxId: f.key.SandboxID}); err != nil || reply == nil {
		t.Fatalf("repeated Stop = %v, %v", reply, err)
	}
	writePodCgroupFixture(t, f.events, "populated 1\nfrozen 0\n")
	f.readState(t, JobPodCgroupPopulated)
	if _, err := f.runtime.RemovePodSandbox(f.ctx, &cri.RemovePodSandboxRequest{PodSandboxId: f.key.SandboxID}); err != nil {
		t.Fatal(err)
	}
	f.requireUnavailable(t)
	if err := f.guard.Close(); err != nil {
		t.Fatal(err)
	}
	stored, err := kubeobserve.ReadJobPodCgroupStopSample(f.ctx, f.config.JournalDirectory, f.key)
	if err != nil || stored != first {
		t.Fatalf("historical sample after Remove and Guard exit = %+v, %v, want %+v", stored, err, first)
	}
}

func TestGuardPreservesAcceptedStopWhenEmptyCgroupSampleCannotBeRecorded(t *testing.T) {
	f := newJobPodCgroupFixture(t, "drain-on-stop", nil)
	blocker := filepath.Join(f.config.JournalDirectory, f.key.Scope.RuntimeIncarnation, f.key.SandboxID+".stop-cgroup.json")
	if err := os.Mkdir(blocker, 0700); err != nil {
		t.Fatal(err)
	}
	f.runAndStop(t, func() {})
	f.readState(t, JobPodCgroupEmpty)
	f.requireNoStopSample(t)
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	f.requireNoStopSample(t)
	if _, err := f.runtime.RemovePodSandbox(f.ctx, &cri.RemovePodSandboxRequest{PodSandboxId: f.key.SandboxID}); err != nil {
		t.Fatalf("sample write failure stopped CRI forwarding: %v", err)
	}
}

func TestGuardPreservesSandboxEffectsWithoutCgroupEvidence(t *testing.T) {
	for _, tt := range []struct {
		name       string
		change     func(*policyTestFixture)
		beforeStop func(*jobPodCgroupFixture)
		mode       string
		wantStop   codes.Code
	}{
		{name: "missing trusted QoS", change: func(p *policyTestFixture) { p.pod.Status.QoSClass = "" }},
		{name: "service account differs", change: func(p *policyTestFixture) { p.pod.Spec.ServiceAccountName = "another-sa" }},
		{name: "replaced node", change: func(p *policyTestFixture) { p.nodeUID = "replacement-node" }},
		{name: "node replaced during enrollment", change: func(p *policyTestFixture) { p.lastNodeUID = "replacement-node" }},
		{name: "node differs from Pod assignment", change: func(p *policyTestFixture) { p.pod.Spec.NodeName = "different-node" }},
		{name: "Job access denied", change: func(p *policyTestFixture) { p.jobStatus = http.StatusForbidden }},
		{name: "other Pod runtime class", change: func(p *policyTestFixture) { p.pod.Spec.RuntimeClassName = "other" }},
		{name: "other Job runtime class", change: func(p *policyTestFixture) {
			template := p.job["spec"].(map[string]any)["template"].(map[string]any)
			template["spec"].(map[string]any)["runtimeClassName"] = "other"
		}},
		{name: "different cgroup parent", mode: "wrong-parent"},
		{name: "no live sandbox task", mode: "no-task"},
		{name: "absent before idempotent stop", beforeStop: func(f *jobPodCgroupFixture) { f.upstream.present.Store(false) }},
		{name: "absent after successful stop", mode: "remove-on-stop"},
		{name: "different sandbox incarnation after stop", mode: "recreate-on-stop"},
		{name: "definitive stop failure", mode: "stop-failure", wantStop: codes.FailedPrecondition},
		{name: "ordinary handler", mode: "ordinary"},
		{name: "native handler differs from Run request", mode: "wrong-native-handler"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newJobPodCgroupFixture(t, tt.mode, tt.change)
			switch tt.mode {
			case "ordinary":
				f.run.RuntimeHandler = "ordinary"
			case "wrong-parent":
				f.run.Config.Linux.CgroupParent = podCgroupParent(podCgroupCgroupfs, podCgroupGuaranteed, f.key.PodUID)
			}
			if got, err := f.runtime.RunPodSandbox(f.ctx, f.run); err != nil || got.GetPodSandboxId() != f.key.SandboxID ||
				f.upstream.runs.Load() != 1 {
				t.Fatalf("Run effect was masked: result=%v err=%v count=%d", got, err, f.upstream.runs.Load())
			}
			if tt.beforeStop != nil {
				tt.beforeStop(&f)
			}
			writePodCgroupFixture(t, f.events, "populated 0\n")
			if _, err := f.runtime.StopPodSandbox(f.ctx, &cri.StopPodSandboxRequest{PodSandboxId: f.key.SandboxID}); status.Code(err) != tt.wantStop ||
				f.upstream.stops.Load() != 1 {
				t.Fatalf("Stop effect was masked: err=%v count=%d", err, f.upstream.stops.Load())
			}
			f.requireUnavailable(t)
			f.requireNoStopSample(t)
			if tt.mode == "ordinary" && (len(f.policy.paths()) != 0 || f.upstream.statusReads.Load() != 0) {
				t.Fatalf("ordinary handler incurred witness lookup: Kubernetes=%v sandbox reads=%d", f.policy.paths(), f.upstream.statusReads.Load())
			}
		})
	}
}

func TestGuardKeepsAcceptedSandboxMutationAfterCallerCancelsDuringObservation(t *testing.T) {
	f := newJobPodCgroupFixture(t, "", nil)
	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	observed := false
	observation := &lifecycleObservation{
		before: func(ctx context.Context) bool {
			cancel()
			if ctx.Err() != nil {
				t.Fatalf("the Guard lost its observation context: %v", ctx.Err())
			}
			return true
		},
		after: func(_ context.Context, _ any, err error) {
			observed = err == nil
		},
	}
	got, err := f.guard.withLifecycleObservation(ctx, f.config.MutationTimeout, func(ctx context.Context) (any, error) {
		return f.guard.runtime.RunPodSandbox(ctx, f.run)
	}, observation)
	reply, ok := got.(*cri.RunPodSandboxResponse)
	if err != nil || !ok || reply.GetPodSandboxId() != f.key.SandboxID || f.upstream.runs.Load() != 1 || !observed {
		t.Fatalf("accepted native mutation was lost: reply=%v err=%v calls=%d observed=%t", got, err, f.upstream.runs.Load(), observed)
	}
}

type jobPodCgroupFixture struct {
	guardTestFixture
	policy   *policyTestFixture
	upstream *jobPodCgroupTestRuntime
	run      *cri.RunPodSandboxRequest
	key      JobPodCgroupKey
	events   string
}

func newJobPodCgroupFixture(t *testing.T, mode string, change func(*policyTestFixture)) jobPodCgroupFixture {
	t.Helper()
	api := newPolicyTestFixture(t)
	api.mu.Lock()
	setTerminalJobPolicyFixture(api)
	api.pod.Status.QoSClass = podCgroupBurstable
	if change != nil {
		change(api)
	}
	api.mu.Unlock()
	policy, err := NewKubernetesPolicy(api.config)
	if err != nil {
		t.Fatal(err)
	}
	tree := newPodCgroupFixture(t, podCgroupCgroupfs)
	const handler = "protected-handler"
	id := strings.Repeat("a", 64)
	parent := podCgroupParent(tree.driver, podCgroupBurstable, api.pod.Metadata.UID)
	leaf := parent + "/" + id
	pid := strconv.Itoa(os.Getpid())
	events := filepath.Join(tree.rootPath, strings.TrimPrefix(parent, "/"), "cgroup.events")
	writePodCgroupFixture(t, events, "populated 1\nfrozen 0\n")
	writePodCgroupFixture(t, filepath.Join(tree.rootPath, strings.TrimPrefix(leaf, "/"), "cgroup.procs"), pid+"\n")
	writePodCgroupFixture(t, filepath.Join(tree.proc.Name(), pid, "cgroup"), "0::"+leaf+"\n")
	nativeHandler := handler
	if mode == "wrong-native-handler" {
		nativeHandler = "other"
	}
	upstream := &jobPodCgroupTestRuntime{id: id, metadata: api.sandbox, handler: nativeHandler, mode: mode, events: events}
	upstream.createdAt.Store(12)
	native := &podCgroupTestTasks{id: id, pid: uint32(os.Getpid())}
	native.running.Store(mode != "no-task")
	guard := newGuardTestFixtureWithSetup(t, upstream, guardExecClass, native, func(config *Config) {
		config.PodPolicy = policy
		config.Runtime.NodeName = policy.nodeName
		config.Scope.NodeUID = string(policy.nodeUID)
	}, func(guard *Guard) {
		// Exercise the installed lifecycle with isolated cgroup and proc files.
		guard.jobPodCgroups = &jobPodCgroups{tree: tree, policy: policy, handler: handler, records: make(map[string]*jobPodCgroupRecord)}
	})
	return jobPodCgroupFixture{guardTestFixture: guard, policy: api, upstream: upstream, events: events,
		run: &cri.RunPodSandboxRequest{RuntimeHandler: handler, Config: &cri.PodSandboxConfig{
			Metadata: proto.CloneOf(api.sandbox), Linux: &cri.LinuxPodSandboxConfig{CgroupParent: parent},
		}},
		key: JobPodCgroupKey{Scope: guard.config.Scope, NamespaceUID: api.namespaceUID, JobUID: terminalJobTestUID,
			PodUID: api.pod.Metadata.UID, SandboxID: id}}
}

func (f *jobPodCgroupFixture) runAndStop(t *testing.T, beforeStop func()) {
	t.Helper()
	if got, err := f.runtime.RunPodSandbox(f.ctx, f.run); err != nil || got.GetPodSandboxId() != f.key.SandboxID {
		t.Fatalf("Run = %v, %v", got, err)
	}
	beforeStop()
	if _, err := f.runtime.StopPodSandbox(f.ctx, &cri.StopPodSandboxRequest{PodSandboxId: f.key.SandboxID}); err != nil {
		t.Fatalf("Stop = %v", err)
	}
}

func (f *jobPodCgroupFixture) readState(t *testing.T, expected JobPodCgroupState) {
	t.Helper()
	if got, err := f.guard.ReadJobPodCgroup(f.ctx, f.key); err != nil || got.Key != f.key || got.State != expected || got.SampledAt.IsZero() {
		t.Fatalf("cgroup sample = %+v, %v, want %q", got, err, expected)
	}
}

func (f *jobPodCgroupFixture) requireUnavailable(t *testing.T) {
	t.Helper()
	if got, err := f.guard.ReadJobPodCgroup(f.ctx, f.key); !errors.Is(err, kubeobserve.ErrRuntimeUnavailable) ||
		got != (JobPodCgroupObservation{}) {
		t.Fatalf("unconfirmed sandbox gave cgroup evidence: %+v, %v", got, err)
	}
}

func (f *jobPodCgroupFixture) requireNoStopSample(t *testing.T) {
	t.Helper()
	if got, err := kubeobserve.ReadJobPodCgroupStopSample(f.ctx, f.config.JournalDirectory, f.key); !errors.Is(err, kubeobserve.ErrRuntimeUnavailable) ||
		got != (kubeobserve.JobPodCgroupStopSample{}) {
		t.Fatalf("unexpected historical cgroup sample: %+v, %v", got, err)
	}
}

type jobPodCgroupTestRuntime struct {
	guardTestRuntime
	id, handler string
	metadata    *cri.PodSandboxMetadata
	mode        string
	events      string
	present     atomic.Bool
	stopped     atomic.Bool
	createdAt   atomic.Int64
	runs        atomic.Int32
	stops       atomic.Int32
	statusReads atomic.Int32
}

func (r *jobPodCgroupTestRuntime) RunPodSandbox(context.Context, *cri.RunPodSandboxRequest) (*cri.RunPodSandboxResponse, error) {
	r.runs.Add(1)
	r.present.Store(true)
	return &cri.RunPodSandboxResponse{PodSandboxId: r.id}, nil
}

func (r *jobPodCgroupTestRuntime) StopPodSandbox(context.Context, *cri.StopPodSandboxRequest) (*cri.StopPodSandboxResponse, error) {
	r.stops.Add(1)
	switch r.mode {
	case "stop-failure":
		return nil, status.Error(codes.FailedPrecondition, "native sandbox stop refused")
	case "remove-on-stop":
		r.present.Store(false)
	case "recreate-on-stop":
		r.createdAt.Add(1)
	case "drain-on-stop":
		if err := os.WriteFile(r.events, []byte("populated 0\nfrozen 0\n"), 0600); err != nil {
			return nil, status.Error(codes.Internal, "fixture could not drain cgroup")
		}
	}
	r.stopped.Store(true)
	return &cri.StopPodSandboxResponse{}, nil
}

func (r *jobPodCgroupTestRuntime) RemovePodSandbox(context.Context, *cri.RemovePodSandboxRequest) (*cri.RemovePodSandboxResponse, error) {
	r.present.Store(false)
	return &cri.RemovePodSandboxResponse{}, nil
}

func (r *jobPodCgroupTestRuntime) PodSandboxStatus(_ context.Context, req *cri.PodSandboxStatusRequest) (*cri.PodSandboxStatusResponse, error) {
	r.statusReads.Add(1)
	if req.GetPodSandboxId() != r.id || !r.present.Load() {
		return nil, status.Error(codes.NotFound, "unknown sandbox")
	}
	state := cri.PodSandboxState_SANDBOX_READY
	if r.stopped.Load() {
		state = cri.PodSandboxState_SANDBOX_NOTREADY
	}
	return &cri.PodSandboxStatusResponse{Status: &cri.PodSandboxStatus{Id: r.id, RuntimeHandler: r.handler,
		Metadata: proto.CloneOf(r.metadata), CreatedAt: r.createdAt.Load(), State: state}}, nil
}

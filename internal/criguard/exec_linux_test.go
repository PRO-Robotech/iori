// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package criguard

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	tasks "github.com/containerd/containerd/api/services/tasks/v1"
	"github.com/containerd/containerd/api/types/task"
	"github.com/gowebpki/jcs"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

const (
	guardExecClass = "iori-exec"
	guardExecPID   = uint32(1234)
	guardExecPod   = kubeobserve.UID("fixture-pod-uid")
)

var (
	guardExecContainer = strings.Repeat("a", 64)
	guardExecSandbox   = strings.Repeat("b", 64)
)

func TestGuardAuthorizesOneExecHookWhileStartOwnsLifecycle(t *testing.T) {
	f := newGuardTestFixtureForClass(t, &guardTestRuntime{}, guardExecClass, nil)
	grant := seedExecBirth(t, f)
	requireDenied := func(ctx context.Context, id, sandbox string, pod kubeobserve.UID) {
		t.Helper()
		if birth, err := f.guard.AuthorizeExecStart(ctx, id, sandbox, pod); !errors.Is(err, kubeobserve.ErrRuntimeUnavailable) || birth != (kubeobserve.ManifestBirth{}) {
			t.Fatalf("unexpected hook authorization for %q %q %q: %v, %v", id, sandbox, pod, birth, err)
		}
	}
	requireDenied(f.ctx, guardExecContainer, guardExecSandbox, guardExecPod)
	_, err := f.guard.withLifecycle(f.ctx, 3*time.Second, func(work context.Context) (any, error) {
		canceled, cancel := context.WithCancel(work)
		cancel()
		stopped := f.guard.beginExecStart(canceled, grant)
		requireDenied(work, guardExecContainer, guardExecSandbox, guardExecPod)
		if at := f.guard.finishExecStart(stopped); at != 0 {
			t.Fatalf("canceled pending Start spent authorization at %d", at)
		}
		attempt := f.guard.beginExecStart(work, grant)
		requireDenied(work, strings.Repeat("c", 64), guardExecSandbox, guardExecPod)
		requireDenied(work, guardExecContainer, strings.Repeat("c", 64), guardExecPod)
		requireDenied(work, guardExecContainer, guardExecSandbox, "another-pod")
		birth, err := f.guard.AuthorizeExecStart(work, guardExecContainer, guardExecSandbox, guardExecPod)
		if err != nil || birth != grant.birth {
			t.Fatalf("synchronous hook under the Start lock: %v, %v", birth, err)
		}
		requireDenied(work, guardExecContainer, guardExecSandbox, guardExecPod)
		if at := f.guard.finishExecStart(attempt); at == 0 {
			t.Fatal("the completed Start lost the spent authorization")
		}
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	requireDenied(f.ctx, guardExecContainer, guardExecSandbox, guardExecPod)
}

func TestGuardJoinsExecEvidenceToTheSameLiveNativeTask(t *testing.T) {
	upstream := &guardExecRuntime{created: time.Now().Add(-2 * time.Second).UnixNano()}
	f := newGuardTestFixtureForClass(t, upstream, guardExecClass, &guardExecTasks{runtime: upstream})
	grant := seedExecBirth(t, f)
	grant.createdAt = upstream.created
	grant.sandboxAt = upstream.created - 1
	grant.started = true
	grant.execAuthorizedAt = grant.birth.RecordedAt.Add(time.Millisecond).UnixNano()
	grant.execCompletedAt = grant.execAuthorizedAt + 100
	upstream.started.Store(grant.execAuthorizedAt + 20)
	upstream.pid.Store(guardExecPID)
	f.guard.starts[guardExecContainer] = grant
	key := grant.birth.Key
	boot, _, _ := strings.Cut(key.Scope.RuntimeIncarnation, ".")
	fact := kubeobserve.ContainerExec{Key: key, HostPID: guardExecPID, BootID: boot,
		LauncherSHA256: strings.Repeat("a", 64), ApplicationSHA256: strings.Repeat("b", 64),
		ProcessStartBootNS: 1, LauncherExecBootNS: 2, ApplicationExecBootNS: 3}
	read := guardExecHistoryFunc(func(_ context.Context, key kubeobserve.ManifestBirthKey) (kubeobserve.ContainerExec, error) {
		if key != fact.Key {
			t.Fatalf("read the wrong producer key: %v", key)
		}
		return fact, nil
	})
	if got, err := f.guard.ReadContainerExec(f.ctx, key, read); err != nil || got != fact || upstream.reads.Load() != 2 {
		t.Fatalf("exec read with matching task = %v, %v, task reads %d", got, err, upstream.reads.Load())
	}
	assertUnavailable := func(history guardExecHistoryFunc) {
		t.Helper()
		got, err := f.guard.ReadContainerExec(f.ctx, key, history)
		if !errors.Is(err, kubeobserve.ErrRuntimeUnavailable) || got != (kubeobserve.ContainerExec{}) {
			t.Fatalf("unconfirmed exec read = %v, %v", got, err)
		}
	}
	assertUnavailable(func(_ context.Context, _ kubeobserve.ManifestBirthKey) (kubeobserve.ContainerExec, error) {
		wrong := fact
		wrong.HostPID++
		return wrong, nil
	})
	assertUnavailable(func(_ context.Context, _ kubeobserve.ManifestBirthKey) (kubeobserve.ContainerExec, error) {
		upstream.pid.Store(guardExecPID + 1)
		return fact, nil
	})
	upstream.pid.Store(guardExecPID)
	assertUnavailable(func(ctx context.Context, _ kubeobserve.ManifestBirthKey) (kubeobserve.ContainerExec, error) {
		if _, err := f.runtime.StopContainer(ctx, &cri.StopContainerRequest{ContainerId: guardExecContainer}); err != nil {
			t.Fatalf("stop while the producer read was in progress: %v", err)
		}
		return fact, nil
	})
}

func seedExecBirth(t *testing.T, fixture guardTestFixture) startGrant {
	t.Helper()
	identity := kubeobserve.CreatedContainerIdentity{
		Pod:         kubeobserve.Pod{Name: "fixture-pod", Namespace: "fixture-namespace", UID: guardExecPod},
		ContainerID: guardExecContainer, SandboxID: guardExecSandbox, ContainerName: managedContainerName,
	}
	manifest, config := "sha256:"+strings.Repeat("c", 64), "sha256:"+strings.Repeat("d", 64)
	now := time.Now().UTC().Add(-time.Second)
	birth := kubeobserve.ManifestBirth{
		Key: kubeobserve.ManifestBirthKey{Scope: fixture.config.Scope, NamespaceUID: "fixture-namespace-uid", PodUID: guardExecPod,
			SandboxID: identity.SandboxID, ContainerID: identity.ContainerID, ContainerName: identity.ContainerName},
		ImageReference: guardTestImage + "@" + manifest, ManifestDigest: manifest, ConfigDigest: config,
		ManifestMediaType: "application/vnd.oci.image.manifest.v1+json", ManifestSize: 1,
		ContainerCreatedAt: now.Add(-time.Second), RecordedAt: now,
	}
	raw, err := json.Marshal(birth)
	if err != nil {
		t.Fatal(err)
	}
	data, err := jcs.Transform(raw)
	if err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(fixture.config.JournalDirectory, fixture.config.Scope.RuntimeIncarnation)
	if err := os.WriteFile(filepath.Join(directory, guardExecContainer+".json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	return startGrant{identity: identity, birth: birth, execRequired: true}
}

type guardExecHistoryFunc func(context.Context, kubeobserve.ManifestBirthKey) (kubeobserve.ContainerExec, error)

func (f guardExecHistoryFunc) ReadContainerExec(ctx context.Context, key kubeobserve.ManifestBirthKey) (kubeobserve.ContainerExec, error) {
	return f(ctx, key)
}

type guardExecRuntime struct {
	guardTestRuntime
	created int64
	started atomic.Int64
	pid     atomic.Uint32
	reads   atomic.Int32
}

func (r *guardExecRuntime) PodSandboxStatus(_ context.Context, request *cri.PodSandboxStatusRequest) (*cri.PodSandboxStatusResponse, error) {
	if request.GetPodSandboxId() != guardExecSandbox {
		return nil, status.Error(codes.NotFound, "wrong fixture sandbox")
	}
	return &cri.PodSandboxStatusResponse{Status: &cri.PodSandboxStatus{Id: guardExecSandbox,
		State: cri.PodSandboxState_SANDBOX_READY, CreatedAt: r.created - 1,
		Metadata: &cri.PodSandboxMetadata{Name: "fixture-pod", Namespace: "fixture-namespace", Uid: string(guardExecPod)}}}, nil
}

func (r *guardExecRuntime) ListContainers(_ context.Context, request *cri.ListContainersRequest) (*cri.ListContainersResponse, error) {
	if request.GetFilter().GetId() != guardExecContainer || request.GetFilter().GetPodSandboxId() != guardExecSandbox {
		return nil, status.Error(codes.NotFound, "wrong fixture container selector")
	}
	return &cri.ListContainersResponse{Containers: []*cri.Container{{Id: guardExecContainer,
		PodSandboxId: guardExecSandbox, CreatedAt: r.created, Metadata: &cri.ContainerMetadata{Name: managedContainerName}}}}, nil
}

func (r *guardExecRuntime) ContainerStatus(_ context.Context, request *cri.ContainerStatusRequest) (*cri.ContainerStatusResponse, error) {
	if request.GetContainerId() != guardExecContainer {
		return nil, status.Error(codes.NotFound, "wrong fixture container")
	}
	return &cri.ContainerStatusResponse{Status: &cri.ContainerStatus{Id: guardExecContainer,
		State: cri.ContainerState_CONTAINER_RUNNING, CreatedAt: r.created, StartedAt: r.started.Load(),
		Metadata: &cri.ContainerMetadata{Name: managedContainerName}}}, nil
}

type guardExecTasks struct {
	tasks.UnimplementedTasksServer
	runtime *guardExecRuntime
}

func (s *guardExecTasks) Get(ctx context.Context, request *tasks.GetRequest) (*tasks.GetResponse, error) {
	r := s.runtime
	r.reads.Add(1)
	if request.GetContainerID() != guardExecContainer || request.GetExecID() != "" ||
		!slices.Equal(metadata.ValueFromIncomingContext(ctx, "containerd-namespace"), []string{"k8s.io"}) {
		return nil, status.Error(codes.NotFound, "wrong fixture task")
	}
	return &tasks.GetResponse{Process: &task.Process{ID: guardExecContainer, Pid: r.pid.Load(), Status: task.Status_RUNNING}}, nil
}

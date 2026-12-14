// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package criguard

import (
	"context"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

type terminalStartRuntime struct {
	guardTestRuntime
	start chan func(context.Context) error
}

func (r *terminalStartRuntime) StartContainer(ctx context.Context, _ *cri.StartContainerRequest) (*cri.StartContainerResponse, error) {
	select {
	case start := <-r.start:
		if err := start(ctx); err != nil {
			return nil, err
		}
		return &cri.StartContainerResponse{}, nil
	case <-ctx.Done():
		return nil, status.FromContextError(ctx.Err()).Err()
	}
}

func TestGuardTerminalJobExecStartPublishesTheActualStartVerdict(t *testing.T) {
	for _, test := range []struct {
		name                string
		jobUID              kubeobserve.UID
		verdict             codes.Code
		retireAfterMutation bool
	}{
		{"accepted Job", terminalJobTestUID, codes.OK, false},
		{"definitively rejected Job", terminalJobTestUID, codes.PermissionDenied, false},
		{"successful mutation in a retired epoch", terminalJobTestUID, codes.OK, true},
		{"ordinary live exec", "", codes.OK, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			upstream := &terminalStartRuntime{start: make(chan func(context.Context) error, 1)}
			f := newGuardTestFixtureForClass(t, upstream, guardExecClass, nil)
			grant := seedExecBirth(t, f)
			grant.terminalJobUID = test.jobUID
			authorized := make(chan kubeobserve.ExecStartAuthorization, 1)
			upstream.start <- func(ctx context.Context) error {
				auth, err := f.guard.AuthorizeObservedExecStart(ctx, guardExecContainer, guardExecSandbox, guardExecPod)
				if err != nil || auth.Birth != grant.birth || auth.JobUID != test.jobUID {
					t.Error("synchronous hook did not receive the exact guarded authorization", err)
					return status.Error(codes.FailedPrecondition, "test hook rejected")
				}
				select {
				case <-auth.TerminalOutcome:
					t.Error("terminal verdict published before the runtime replied")
					return status.Error(codes.FailedPrecondition, "test early verdict")
				default:
				}
				authorized <- auth
				if test.verdict != codes.OK {
					return status.Error(test.verdict, "test definitive rejection")
				}
				return nil
			}
			_, err := f.guard.withLifecycle(f.ctx, 3*time.Second, func(work context.Context) (any, error) {
				result, err := f.guard.startAuthorizedContainer(work, &cri.StartContainerRequest{ContainerId: guardExecContainer}, grant)
				if test.retireAfterMutation {
					f.guard.cancel()
				}
				return result, err
			})
			want := test.verdict
			if test.retireAfterMutation {
				want = codes.Unavailable
			}
			if status.Code(err) != want {
				t.Fatalf("Start result = %v, want %s", err, want)
			}
			var auth kubeobserve.ExecStartAuthorization
			select {
			case auth = <-authorized:
			case <-f.ctx.Done():
				t.Fatal("hook did not deliver authorization")
			}
			if test.jobUID == "" {
				if auth.TerminalOutcome != nil {
					t.Fatal("live-only exec received terminal enrollment")
				}
				return
			}
			select {
			case accepted, ok := <-auth.TerminalOutcome:
				if !ok || accepted != (want == codes.OK) {
					t.Fatalf("terminal accepted = %v, ok = %v, want Start status %v", accepted, ok, want)
				}
			case <-f.ctx.Done():
				t.Fatal("Start verdict unavailable")
			}
			if f.guard.journal.Active() == test.retireAfterMutation {
				t.Fatal("terminal Start verdict did not follow the guard epoch")
			}
		})
	}
}

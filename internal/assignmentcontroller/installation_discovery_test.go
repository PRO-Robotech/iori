// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type installationDiscoveryFixture struct {
	accountDiscoveryReader
	controller, account string
}

func (r *installationDiscoveryFixture) BoundController() (string, string) {
	return r.controller, r.account
}

type installationOwnerTestTransport func(context.Context, []byte) ([]byte, int, error)

func (f installationOwnerTestTransport) PostStatus(ctx context.Context, body []byte) ([]byte, int, error) {
	return f(ctx, body)
}

func installationControllerFixture(t *testing.T) (*slotControllerFixture, *installationDiscoveryFixture, Enrollment) {
	t.Helper()
	return installationControllerForSlot(newSlotControllerFixture(t, slotControllerOptions{}))
}

func installationControllerForSlot(f *slotControllerFixture) (*slotControllerFixture, *installationDiscoveryFixture, Enrollment) {
	t := f.t
	t.Helper()
	template := f.enrollment
	template.Address = fenceproof.Address{AccountID: "installation-account"}
	template.Owners = append([]Owner(nil), f.enrollment.Owners...)
	template.Owners[0].Address = template.Address
	template.InitialWorkloadSlot = nil
	reader := &installationDiscoveryFixture{controller: template.Owners[0].ControllerID, account: template.Address.AccountID}
	reader.listProjects = func(context.Context, *ioriv1.ListAssignedProjectsRequest) (*ioriv1.ListAssignedProjectsResponse, error) {
		return &ioriv1.ListAssignedProjectsResponse{ProjectIds: []string{f.enrollment.Address.ProjectID}}, nil
	}
	reader.list = func(_ context.Context, request *ioriv1.ListTargetsRequest) (*ioriv1.ListTargetsResponse, error) {
		if request.GetProjectId() != f.enrollment.Address.ProjectID || request.GetPageToken() != "" {
			t.Fatalf("unexpected discovery scope: %v", request)
		}
		return &ioriv1.ListTargetsResponse{Targets: []*ioriv1.ControllerTargetSummary{proto.CloneOf(f.live.GetTarget())}}, nil
	}
	reader.get = f.fixture.GetTarget
	return f, reader, template
}

func TestInstallationDiscoveryBindsExactForeignOwnerAndReplays(t *testing.T) {
	f, reader, template := installationControllerFixture(t)
	open := func() {
		t.Helper()
		var err error
		f.controller, err = NewForInstallation(reader, f.fixture, f.journal, f.verifier, template)
		if err != nil {
			t.Fatal(err)
		}
	}
	open()
	f.setRevision(0)
	if err := f.controller.visitTargets(t.Context(), func(enrollment Enrollment) {
		t.Fatalf("an empty declaration was enrolled for effects: %+v", enrollment.Address)
	}, func(event Event) {
		t.Fatalf("unexpected discovery failure: %v", event.Err)
	}); err != nil || f.ownerReads != 0 {
		t.Fatalf("first assignment discovery = %v, owner reads = %d", err, f.ownerReads)
	}

	f.setRevision(1)
	var enrolled Enrollment
	if err := f.controller.visitTargets(t.Context(), func(enrollment Enrollment) {
		enrolled = enrollment
	}, func(event Event) {
		t.Fatalf("unexpected owner discovery failure: %v", event.Err)
	}); err != nil {
		t.Fatal(err)
	}
	if enrolled.Address != f.enrollment.Address || enrolled.Owners[0].Address != f.enrollment.Address ||
		enrolled.Owners[0].ControllerID != reader.controller || f.ownerReads != 1 || enrolled.installationPair.Revision != 1 ||
		enrolled.Binding == bindProjectTemplate(template, enrolled.Address).Binding {
		t.Fatalf("confirmed foreign owner = %+v, reads = %d", enrolled, f.ownerReads)
	}

	f.enrollment = enrolled
	f.loseReport = true
	f.poll(errTransportLost)
	revoked := status.Error(codes.NotFound, "grant revoked before replay")
	reader.get = func(context.Context, string) (*ioriv1.ControllerTarget, error) { return nil, revoked }
	f.poll(revoked)
	if len(f.reports) != 1 || f.owners[0].openWrites != 0 {
		t.Fatal("a revoked grant reached replay or opened the owner")
	}
	reader.get = f.fixture.GetTarget
	f.restart()
	open()
	f.poll(nil)
	if len(f.reports) != 2 || f.keys[0] != f.keys[1] || f.owners[0].closeWrites != 1 ||
		f.owners[0].openWrites != 1 || f.posts.Load() != 0 {
		t.Fatalf("foreign owner replay: reports=%d close=%d open=%d native creates=%d",
			len(f.reports), f.owners[0].closeWrites, f.owners[0].openWrites, f.posts.Load())
	}
	f.ownerUID = "replacement"
	f.poll(errRecoveryRequired)
	if f.owners[0].openWrites != 1 || len(f.reports) != 2 {
		t.Fatal("replacement native UID reused the previous owner binding")
	}
}

func TestInstallationDiscoveryRechecksGrantRevisionAndOwner(t *testing.T) {
	for _, tc := range []struct {
		name      string
		change    func(*slotControllerFixture, *installationDiscoveryFixture, *Enrollment)
		want      error
		wantReads int
	}{
		{"other controller", func(_ *slotControllerFixture, r *installationDiscoveryFixture, _ *Enrollment) {
			r.controller = "another-controller"
		}, errInstallationEnrollment, 0},
		{"unconfirmed Project grant", func(_ *slotControllerFixture, r *installationDiscoveryFixture, _ *Enrollment) {
			r.get = func(context.Context, string) (*ioriv1.ControllerTarget, error) {
				return nil, status.Error(codes.NotFound, "denied")
			}
		}, status.Error(codes.NotFound, "denied"), 0},
		{"wrong inventory", func(f *slotControllerFixture, _ *installationDiscoveryFixture, _ *Enrollment) {
			f.live.ProtectedTargets[0].TargetId = "another-owner"
		}, errTargetChanged, 0},
		{"other exact owner scope", func(f *slotControllerFixture, _ *installationDiscoveryFixture, _ *Enrollment) {
			f.owners[0].scope.Address.ProjectID = "another-project"
		}, ownercontrol.ErrScope, 0},
		{"owner proved a different namespace", func(f *slotControllerFixture, _ *installationDiscoveryFixture, _ *Enrollment) {
			f.owners[0].addr.AccountID = "different-account"
		}, errOwnerResponse, 1},
		{"grant revoked during owner check", func(_ *slotControllerFixture, r *installationDiscoveryFixture, e *Enrollment) {
			transport := e.Owners[0].Transport
			e.Owners[0].Transport = installationOwnerTestTransport(func(ctx context.Context, raw []byte) ([]byte, int, error) {
				body, code, err := transport.PostStatus(ctx, raw)
				r.get = func(context.Context, string) (*ioriv1.ControllerTarget, error) {
					return nil, status.Error(codes.NotFound, "revoked")
				}
				return body, code, err
			})
		}, status.Error(codes.NotFound, "revoked"), 1},
		{"revision changed during owner check", func(f *slotControllerFixture, _ *installationDiscoveryFixture, e *Enrollment) {
			transport := e.Owners[0].Transport
			e.Owners[0].Transport = installationOwnerTestTransport(func(ctx context.Context, raw []byte) ([]byte, int, error) {
				body, code, err := transport.PostStatus(ctx, raw)
				f.setRevision(2)
				return body, code, err
			})
		}, errTargetChanged, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, reader, template := installationControllerFixture(t)
			controller, err := NewForInstallation(reader, f.fixture, f.journal, f.verifier, template)
			if err != nil {
				t.Fatal(err)
			}
			f.controller = controller
			tc.change(f, reader, &template)
			// Apply the test's trusted transport change without altering the
			// canonical address or any observed target facts.
			controller.account.template.Owners[0].Transport = template.Owners[0].Transport
			if tc.want == errInstallationEnrollment {
				if _, err := NewForInstallation(reader, f.fixture, f.journal, f.verifier, template); !errors.Is(err, tc.want) {
					t.Fatalf("startup with a different controller = %v", err)
				}
			}
			f.poll(tc.want)
			f.noEffects()
			if f.ownerReads != tc.wantReads || f.posts.Load() != 0 {
				t.Fatalf("unsafe discovery reached the owner or native writer: reads=%d creates=%d", f.ownerReads, f.posts.Load())
			}
		})
	}
}

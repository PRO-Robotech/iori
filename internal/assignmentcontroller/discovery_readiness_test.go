// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"errors"
	"slices"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type discoveryReader struct {
	list func(context.Context, *ioriv1.ListTargetsRequest) (*ioriv1.ListTargetsResponse, error)
	get  func(context.Context, string) (*ioriv1.ControllerTarget, error)
}

func (r discoveryReader) ListTargets(ctx context.Context, request *ioriv1.ListTargetsRequest) (*ioriv1.ListTargetsResponse, error) {
	return r.list(ctx, request)
}

func (r discoveryReader) GetTarget(ctx context.Context, environment string) (*ioriv1.ControllerTarget, error) {
	return r.get(ctx, environment)
}

func TestDiscoveryReadinessRequiresEveryEnrolledProjectPage(t *testing.T) {
	pages := make(map[string][]string)
	c := Controller{
		enrollments: []Enrollment{
			{Address: fenceproof.Address{AccountID: "account", ProjectID: "project-a", EnvironmentID: "ien-00000000000000001"}},
			{Address: fenceproof.Address{AccountID: "account", ProjectID: "project-b", EnvironmentID: "ien-00000000000000002"}},
		},
		reader: discoveryReader{
			list: func(_ context.Context, request *ioriv1.ListTargetsRequest) (*ioriv1.ListTargetsResponse, error) {
				project, cursor := request.GetProjectId(), request.GetPageToken()
				pages[project] = append(pages[project], cursor)
				if project == "project-a" && cursor == "" {
					return &ioriv1.ListTargetsResponse{NextPageToken: proto.String("continuation")}, nil
				}
				return &ioriv1.ListTargetsResponse{}, nil
			},
		},
	}
	observations := 0
	c.PollWithDiscovery(t.Context(), func(event Event) {
		t.Fatalf("unexpected reconciliation event %+v", event)
	}, func(err error) {
		observations++
		if err != nil || len(pages) != 2 || !slices.Equal(pages["project-a"], []string{"", "continuation"}) ||
			!slices.Equal(pages["project-b"], []string{""}) {
			t.Fatalf("observed incomplete or failing pagination: %v, %v", pages, err)
		}
	})
	if observations != 1 {
		t.Fatalf("observations = %d, want one completed discovery even with zero assigned targets", observations)
	}
}

func TestDiscoveryReadinessRejectsIncompletePagination(t *testing.T) {
	denied := status.Error(codes.PermissionDenied, "fixture denied")
	expired := status.Error(codes.Unauthenticated, "fixture expired")
	for _, test := range []struct {
		name string
		page *ioriv1.ListTargetsResponse
		err  error
		want error
	}{
		{"denied", nil, denied, denied},
		{"expired", nil, expired, expired},
		{"timed out", nil, context.DeadlineExceeded, context.DeadlineExceeded},
		{"no page", nil, nil, errTargetChanged},
		{"repeated cursor", &ioriv1.ListTargetsResponse{NextPageToken: proto.String("next")}, nil, errTargetChanged},
	} {
		t.Run(test.name, func(t *testing.T) {
			c := Controller{
				enrollments: []Enrollment{{Address: fenceproof.Address{AccountID: "account", ProjectID: "project"}}},
				reader: discoveryReader{list: func(_ context.Context, request *ioriv1.ListTargetsRequest) (*ioriv1.ListTargetsResponse, error) {
					if request.GetPageToken() == "" {
						return &ioriv1.ListTargetsResponse{NextPageToken: proto.String("next")}, nil
					}
					return test.page, test.err
				}},
			}
			var events, observations int
			c.PollWithDiscovery(t.Context(), func(event Event) {
				events++
				if observations != 1 || !errors.Is(event.Err, test.want) {
					t.Fatalf("failed page emitted before invalidation, or with wrong error: %v", event.Err)
				}
			}, func(err error) {
				observations++
				if !errors.Is(err, test.want) {
					t.Fatalf("observed %v, want %v", err, test.want)
				}
			})
			if events != 1 || observations != 1 {
				t.Fatalf("want one failed observation and event, got %d observations and %d events", observations, events)
			}
		})
	}
}

func TestDiscoveryReadinessIsIndependentOfReconciliation(t *testing.T) {
	address := fenceproof.Address{AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}
	reconcileErr := errors.New("fixture target unavailable")
	var ready bool
	c := Controller{
		enrollments: []Enrollment{{Address: address}},
		reader: discoveryReader{
			list: func(context.Context, *ioriv1.ListTargetsRequest) (*ioriv1.ListTargetsResponse, error) {
				return &ioriv1.ListTargetsResponse{Targets: []*ioriv1.ControllerTargetSummary{
					{Address: &ioriv1.EnvironmentAddress{AccountId: address.AccountID, ProjectId: address.ProjectID,
						ApplicationId: address.ApplicationID, EnvironmentId: address.EnvironmentID}},
				}}, nil
			},
			get: func(_ context.Context, environment string) (*ioriv1.ControllerTarget, error) {
				if !ready || environment != address.EnvironmentID {
					t.Fatalf("unexpected target read %q before successful discovery %t", environment, ready)
				}
				return nil, reconcileErr
			},
		},
	}
	events := 0
	c.PollWithDiscovery(t.Context(), func(event Event) {
		events++
		if event.Address != address || !errors.Is(event.Err, reconcileErr) {
			t.Fatalf("unexpected event %+v", event)
		}
	}, func(err error) {
		if ready || err != nil {
			t.Fatalf("unexpected observation: %v", err)
		}
		ready = true
	})
	if !ready || events != 1 {
		t.Fatal("a target reconciliation failure affected discovery readiness")
	}
}

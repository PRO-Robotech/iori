// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type accountDiscoveryReader struct {
	discoveryReader
	listProjects func(context.Context, *ioriv1.ListAssignedProjectsRequest) (*ioriv1.ListAssignedProjectsResponse, error)
}

func (r accountDiscoveryReader) ListAssignedProjects(ctx context.Context, request *ioriv1.ListAssignedProjectsRequest) (*ioriv1.ListAssignedProjectsResponse, error) {
	return r.listProjects(ctx, request)
}

func TestAccountDiscoveryFindsNewAssignmentAndRecoversAfterRestart(t *testing.T) {
	f := newFixture(t)
	template := f.enrollment
	template.Address = fenceproof.Address{AccountID: f.enrollment.Address.AccountID}
	template.Owners = append([]Owner(nil), f.enrollment.Owners...)
	for i := range template.Owners {
		template.Owners[i].Address = template.Address
		if template.Owners[i].Target.Kind == "workloads" {
			template.Owners[i].OrdinaryWorkloadComponentID = "web"
		}
	}
	f.enrollment = bindProjectTemplate(template, f.enrollment.Address)
	projectID := f.enrollment.Address.ProjectID
	var assigned bool
	var projectsListed, targetsListed int
	reader := accountDiscoveryReader{discoveryReader: discoveryReader{
		list: func(_ context.Context, request *ioriv1.ListTargetsRequest) (*ioriv1.ListTargetsResponse, error) {
			targetsListed++
			if !assigned || request.GetProjectId() != projectID || request.GetPageToken() != "" {
				t.Fatalf("unexpected target discovery scope: %v", request)
			}
			foreign := proto.CloneOf(f.live.GetTarget())
			foreign.Address.AccountId = "foreign-account"
			return &ioriv1.ListTargetsResponse{Targets: []*ioriv1.ControllerTargetSummary{foreign, proto.CloneOf(f.live.GetTarget())}}, nil
		},
		get: f.GetTarget,
	}, listProjects: func(_ context.Context, request *ioriv1.ListAssignedProjectsRequest) (*ioriv1.ListAssignedProjectsResponse, error) {
		projectsListed++
		if !assigned {
			return &ioriv1.ListAssignedProjectsResponse{}, nil
		}
		if request.GetPageToken() == "" {
			return &ioriv1.ListAssignedProjectsResponse{NextPageToken: proto.String("after-filtered")}, nil
		}
		if request.GetPageToken() != "after-filtered" {
			t.Fatalf("unexpected project cursor: %q", request.GetPageToken())
		}
		return &ioriv1.ListAssignedProjectsResponse{ProjectIds: []string{projectID}}, nil
	}}
	open := func() {
		t.Helper()
		var err error
		f.controller, err = NewForAccount(reader, f, f.journal, f.verifier, template)
		if err != nil {
			t.Fatal(err)
		}
	}
	open()
	var observed bool
	f.controller.PollWithDiscovery(t.Context(), func(event Event) {
		t.Fatalf("an empty assignment list produced work: %+v", event)
	}, func(err error) {
		observed = err == nil
	})
	if !observed || projectsListed != 1 || targetsListed != 0 {
		t.Fatal("empty first installation did not complete a successful discovery")
	}

	assigned = true
	f.loseReport = true
	f.poll(errTransportLost)
	f.restart()
	open()
	f.poll(nil)
	if projectsListed != 5 || targetsListed != 2 || len(f.reports) != 2 || f.keys[0] != f.keys[1] {
		t.Fatal("account discovery did not recover the exact persisted report after restart")
	}
	for _, owner := range f.owners {
		if owner.closeWrites != 1 || owner.openWrites != 1 || !owner.open {
			t.Fatalf("%s repeated a close or open after rediscovery", owner.target.Kind)
		}
	}
}

func TestAccountDiscoveryRequiresOwnersForAssignedAccount(t *testing.T) {
	template := Enrollment{Address: fenceproof.Address{AccountID: "home-account"}}
	foreign := fenceproof.Address{AccountID: "personal-account", ProjectID: "personal-project"}
	reader := accountDiscoveryReader{discoveryReader: discoveryReader{
		list: func(_ context.Context, request *ioriv1.ListTargetsRequest) (*ioriv1.ListTargetsResponse, error) {
			if request.GetProjectId() != foreign.ProjectID {
				t.Fatalf("unexpected assigned Project: %v", request)
			}
			return &ioriv1.ListTargetsResponse{Targets: []*ioriv1.ControllerTargetSummary{{
				Address: &ioriv1.EnvironmentAddress{
					AccountId: foreign.AccountID, ProjectId: foreign.ProjectID,
					ApplicationId: "iap-00000000000000001", EnvironmentId: "ien-00000000000000001",
				},
				Generation: 1, Mode: "pending_barrier",
			}}}, nil
		},
		get: func(context.Context, string) (*ioriv1.ControllerTarget, error) {
			t.Fatal("a foreign target reached reconciliation without owner enrollment")
			return nil, nil
		},
	}, listProjects: func(context.Context, *ioriv1.ListAssignedProjectsRequest) (*ioriv1.ListAssignedProjectsResponse, error) {
		return &ioriv1.ListAssignedProjectsResponse{ProjectIds: []string{foreign.ProjectID}}, nil
	}}
	c := Controller{reader: reader, account: &accountDiscovery{reader: reader, template: template, ready: true}}
	var events []Event
	var observed error
	c.PollWithDiscovery(t.Context(), func(event Event) {
		events = append(events, event)
	}, func(err error) { observed = err })
	if !errors.Is(observed, errDiscoveryOwnerEnrollment) || c.account.ready ||
		len(events) != 1 || events[0].Address != foreign || !errors.Is(events[0].Err, observed) {
		t.Fatalf("discovery without the personal Account owners = %v, ready=%v, events=%v", observed, c.account.ready, events)
	}
}

func TestAccountDiscoveryRejectsMalformedProjectTraversal(t *testing.T) {
	for _, tc := range []struct {
		name   string
		second *ioriv1.ListAssignedProjectsResponse
	}{
		{"invalid project", &ioriv1.ListAssignedProjectsResponse{ProjectIds: []string{"a-valid", ".."}}},
		{"duplicate project", &ioriv1.ListAssignedProjectsResponse{ProjectIds: []string{"project-a"}}},
		{"repeated cursor", &ioriv1.ListAssignedProjectsResponse{NextPageToken: proto.String("cursor")}},
		{"missing page", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			targetReads := 0
			template := Enrollment{Address: fenceproof.Address{AccountID: "account"}}
			reader := accountDiscoveryReader{discoveryReader: discoveryReader{list: func(_ context.Context, request *ioriv1.ListTargetsRequest) (*ioriv1.ListTargetsResponse, error) {
				if request.GetProjectId() != "project-a" {
					t.Fatalf("malformed discovery reached target listing: %v", request)
				}
				targetReads++
				return &ioriv1.ListTargetsResponse{}, nil
			}}, listProjects: func(_ context.Context, request *ioriv1.ListAssignedProjectsRequest) (*ioriv1.ListAssignedProjectsResponse, error) {
				if request.GetPageToken() == "" {
					return &ioriv1.ListAssignedProjectsResponse{ProjectIds: []string{"project-a"}, NextPageToken: proto.String("cursor")}, nil
				}
				return tc.second, nil
			}}
			c := Controller{reader: reader, account: &accountDiscovery{reader: reader, template: template}}
			var observed error
			c.PollWithDiscovery(t.Context(), func(event Event) {
				if event.Address != template.Address || !errors.Is(event.Err, errAssignedProjects) {
					t.Fatalf("unexpected account discovery event: %+v", event)
				}
			}, func(err error) { observed = err })
			if !errors.Is(observed, errAssignedProjects) || targetReads != 1 {
				t.Fatalf("target reads: %d, discovery error: %v", targetReads, observed)
			}
		})
	}
}

func TestAccountDiscoveryContinuesAfterThePollBudgetAndExpiredCursor(t *testing.T) {
	template := Enrollment{Address: fenceproof.Address{AccountID: "account"}}
	var reads []string
	var pages []int
	lastPage := assignedProjectPagesPerPoll + 1
	expireNext := false
	reader := accountDiscoveryReader{discoveryReader: discoveryReader{list: func(_ context.Context, request *ioriv1.ListTargetsRequest) (*ioriv1.ListTargetsResponse, error) {
		reads = append(reads, request.GetProjectId())
		return &ioriv1.ListTargetsResponse{}, nil
	}}, listProjects: func(_ context.Context, request *ioriv1.ListAssignedProjectsRequest) (*ioriv1.ListAssignedProjectsResponse, error) {
		index := 0
		if cursor := request.GetPageToken(); cursor != "" {
			var err error
			index, err = strconv.Atoi(cursor)
			if err != nil {
				t.Fatalf("invalid fixture cursor %q: %v", cursor, err)
			}
		}
		pages = append(pages, index)
		if expireNext && index != 0 {
			expireNext = false
			return nil, apierror.Field(codes.InvalidArgument, "INVALID_CURSOR", "/pageToken", "FORMAT", "expired")
		}
		page := &ioriv1.ListAssignedProjectsResponse{ProjectIds: []string{fmt.Sprintf("project-%04d", index)}}
		if index < lastPage {
			page.NextPageToken = proto.String(strconv.Itoa(index + 1))
		}
		return page, nil
	}}
	controller := Controller{reader: reader, account: &accountDiscovery{reader: reader, template: template}}
	poll := func(want error) {
		t.Helper()
		checked := false
		controller.PollWithDiscovery(t.Context(), func(event Event) {
			t.Fatalf("bounded continuation produced a reconciliation error: %+v", event)
		}, func(err error) {
			checked = true
			if !errors.Is(err, want) {
				t.Fatalf("discovery readiness: %v, want %v", err, want)
			}
		})
		if !checked {
			t.Fatal("the controller did not observe discovery readiness")
		}
	}
	poll(errDiscoveryInProgress)
	expireNext = true
	poll(errDiscoveryInProgress)
	poll(nil)
	if !slices.Equal(pages, []int{0, 1, 2, 3, 4, 0, 1, 2, 3, 4, 5}) ||
		len(reads) != 10 || reads[len(reads)-1] != "project-0005" {
		t.Fatalf("continuation did not reach the remaining Projects after a stale cursor: pages %v, reads %v", pages, reads)
	}

	// A fresh pass begins at the start after completion. Readiness remains
	// true while a healthy scan of the same account continues.
	poll(nil)
	if !slices.Equal(pages[len(pages)-4:], []int{0, 1, 2, 3}) {
		t.Fatalf("new scan did not start over: %v", pages)
	}
}

func TestAccountDiscoveryRejectsACursorCycleAcrossPolls(t *testing.T) {
	template := Enrollment{Address: fenceproof.Address{AccountID: "account"}}
	reader := accountDiscoveryReader{listProjects: func(_ context.Context, request *ioriv1.ListAssignedProjectsRequest) (*ioriv1.ListAssignedProjectsResponse, error) {
		current := 0
		if request.GetPageToken() != "" {
			var err error
			current, err = strconv.Atoi(request.GetPageToken())
			if err != nil {
				t.Fatal(err)
			}
		}
		return &ioriv1.ListAssignedProjectsResponse{NextPageToken: proto.String(strconv.Itoa(current%6 + 1))}, nil
	}}
	controller := Controller{reader: reader, account: &accountDiscovery{reader: reader, template: template}}
	for attempt := 0; attempt < 8; attempt++ {
		var observed error
		controller.PollWithDiscovery(t.Context(), func(event Event) {
			if !errors.Is(event.Err, errAssignedProjects) {
				t.Fatalf("unexpected cursor error: %+v", event)
			}
		}, func(err error) { observed = err })
		if errors.Is(observed, errAssignedProjects) {
			return
		}
		if !errors.Is(observed, errDiscoveryInProgress) {
			t.Fatalf("an incomplete cyclic scan signaled readiness: %v", observed)
		}
	}
	t.Fatal("cursor cycle survived multiple bounded polls")
}

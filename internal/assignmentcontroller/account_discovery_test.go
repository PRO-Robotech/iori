// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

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

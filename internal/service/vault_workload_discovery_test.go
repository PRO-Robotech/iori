// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/store"
)

var workloadDiscoveryPin = VaultWorkloadInstallation{
	ControllerHomeAccountID: "acc00000000000000001", ControllerSubjectID: "sva00000000000000001", TargetID: "initial-workload",
}

func TestListVaultWorkloadCandidatesScansOneRegisteredProjectAtATime(t *testing.T) {
	pin := workloadDiscoveryPin
	home := store.Address{AccountID: pin.ControllerHomeAccountID, ProjectID: "prj00000000000000001"}
	filtered := store.Address{AccountID: "acc00000000000000002", ProjectID: "prj00000000000000002"}
	tenant := store.Address{AccountID: "acc00000000000000003", ProjectID: "prj00000000000000003"}
	projects := []store.Address{home, filtered, tenant}
	homeWorkload := vaultDiscoveryAssignment(t, home, "ien-00000000000000001", "", pin.TargetID)
	unregistered := vaultDiscoveryAssignment(t, filtered, "ien-00000000000000002", pin.ControllerHomeAccountID, pin.TargetID)
	otherInstallation := vaultDiscoveryAssignment(t, filtered, "ien-00000000000000003", "acc00000000000000004", pin.TargetID)
	wrongTarget := vaultDiscoveryAssignment(t, tenant, "ien-00000000000000004", pin.ControllerHomeAccountID, "other-target")
	tenantWorkload := vaultDiscoveryAssignment(t, tenant, "ien-00000000000000005", pin.ControllerHomeAccountID, pin.TargetID)
	pending := vaultDiscoveryAssignment(t, tenant, "ien-00000000000000006", pin.ControllerHomeAccountID, pin.TargetID)
	pending.Active, pending.Latest.ActivatedAt = nil, nil
	targets := map[store.Address][]store.AssignmentState{
		home: {homeWorkload}, filtered: {unregistered, otherInstallation}, tenant: {wrongTarget, tenantWorkload, pending},
	}
	var scanned []store.Address
	svc := &Service{
		registration: projectionTargetRegistration(func(_ context.Context, address store.Address) (bool, error) {
			if address != homeWorkload.Address && address != tenantWorkload.Address && address != unregistered.Address {
				t.Errorf("ineligible workload reached registration: %+v", address)
			}
			return address != unregistered.Address, nil
		}),
		assignments: &assignments{repo: vaultDiscoveryRepository{
			projects: func(account, subject, after string, limit int) ([]store.Address, error) {
				if account != pin.ControllerHomeAccountID || subject != pin.ControllerSubjectID || limit != 2 {
					t.Fatalf("unexpected project query: %s %s %s %d", account, subject, after, limit)
				}
				for i, project := range projects {
					if project.ProjectID > after {
						return projects[i:min(i+limit, len(projects))], nil
					}
				}
				return nil, nil
			},
			targets: func(project store.Address, subject string) ([]store.AssignmentState, error) {
				if subject != pin.ControllerSubjectID {
					t.Fatalf("read assignments for another controller %q", subject)
				}
				scanned = append(scanned, project)
				return targets[project], nil
			},
		}},
	}
	var cursor string
	for _, page := range []struct {
		project   store.Address
		candidate []VaultWorkloadCandidate
		next      string
	}{
		{home, []VaultWorkloadCandidate{{Address: homeWorkload.Address, Generation: 1, Revision: 4, TargetsDigest: homeWorkload.Latest.TargetsDigest}}, home.ProjectID},
		{filtered, nil, filtered.ProjectID},
		{tenant, []VaultWorkloadCandidate{{Address: tenantWorkload.Address, Generation: 1, Revision: 4, TargetsDigest: tenantWorkload.Latest.TargetsDigest}}, ""},
	} {
		scanned = nil
		got, err := svc.ListVaultWorkloadCandidates(t.Context(), pin, cursor)
		if err != nil || got.NextProjectID != page.next || !slices.Equal(got.Candidates, page.candidate) ||
			!slices.Equal(scanned, []store.Address{page.project, page.project}) {
			t.Fatalf("page after %q = %+v, scans %+v, error %v", cursor, got, scanned, err)
		}
		cursor = got.NextProjectID
	}
}

func TestListVaultWorkloadCandidatesRejectsChangedOrUncertainPage(t *testing.T) {
	pin := workloadDiscoveryPin
	project := store.Address{AccountID: "acc00000000000000002", ProjectID: "prj00000000000000001"}
	state := vaultDiscoveryAssignment(t, project, "ien-00000000000000001", pin.ControllerHomeAccountID, pin.TargetID)
	for _, reason := range []string{"assignment changed", "project window changed", "registration unavailable", "wrong address"} {
		t.Run(reason, func(t *testing.T) {
			var projectReads, targetReads int
			svc := &Service{
				registration: projectionTargetRegistration(func(context.Context, store.Address) (bool, error) {
					if reason == "registration unavailable" {
						return false, store.ErrWALUnavailable
					}
					return true, nil
				}),
				assignments: &assignments{repo: vaultDiscoveryRepository{
					projects: func(string, string, string, int) ([]store.Address, error) {
						projectReads++
						if reason == "project window changed" && projectReads == 2 {
							return nil, nil
						}
						return []store.Address{project}, nil
					},
					targets: func(store.Address, string) ([]store.AssignmentState, error) {
						targetReads++
						current := state
						if reason == "assignment changed" && targetReads == 2 {
							spec := *current.Current
							spec.Revision++
							current.Current = &spec
						}
						if reason == "wrong address" {
							current.Address.AccountID = pin.ControllerHomeAccountID
						}
						return []store.AssignmentState{current}, nil
					},
				}},
			}
			page, err := svc.ListVaultWorkloadCandidates(t.Context(), pin, "")
			if status.Code(err) != codes.Unavailable || len(page.Candidates) != 0 || page.NextProjectID != "" {
				t.Fatalf("uncertain page disclosed %+v, error %v", page, err)
			}
		})
	}
}

func TestReadInstallationVaultWorkloadTargetUsesPinnedAssignment(t *testing.T) {
	pin := workloadDiscoveryPin
	for _, tc := range []struct {
		name       string
		home       bool
		secondRead func(*store.AssignmentState) error
		withdrawn  bool
		wantErr    codes.Code
	}{
		{name: "native own account", home: true},
		{name: "native tenant account"},
		{name: "controller moved during read", secondRead: func(current *store.AssignmentState) error {
			moved := *current.Latest
			moved.ControllerSubjectID = "sva00000000000000002"
			current.Latest, current.Active = &moved, &moved
			return nil
		}, withdrawn: true},
		{name: "home pin changed during read", secondRead: func(current *store.AssignmentState) error {
			moved := *current.Latest
			moved.ControllerHomeAccountID = "acc00000000000000003"
			current.Latest, current.Active = &moved, &moved
			return nil
		}, withdrawn: true},
		{name: "corrupt target inventory", secondRead: func(current *store.AssignmentState) error {
			changed := *current.Latest
			changed.Targets = nil
			current.Latest = &changed
			return nil
		}, wantErr: codes.Unavailable},
		{name: "uncertain assignment", secondRead: func(*store.AssignmentState) error { return store.ErrWALUnavailable }, wantErr: codes.Unavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			project := store.Address{AccountID: "acc00000000000000002", ProjectID: "prj00000000000000001"}
			home := pin.ControllerHomeAccountID
			if tc.home {
				project.AccountID, home = home, ""
			}
			state := vaultDiscoveryAssignment(t, project, "ien-00000000000000001", home, pin.TargetID)
			reads := 0
			svc := &Service{
				registration: projectionTargetRegistration(func(_ context.Context, address store.Address) (bool, error) {
					return address == state.Address, nil
				}),
				assignments: &assignments{
					repo: projectionTargetRepository{read: func(_ context.Context, address store.Address) (store.AssignmentState, error) {
						if address != state.Address {
							t.Fatal("target read changed scope")
						}
						reads++
						current := state
						if reads == 2 && tc.secondRead != nil {
							err := tc.secondRead(&current)
							return current, err
						}
						return current, nil
					}},
					plans: projectionTargetPlanner(func(_ context.Context, query AssignmentPlanQuery) (AssignmentPlan, error) {
						if query.ControllerSubjectID != pin.ControllerSubjectID || query.Latest.ControllerHomeAccountID != home {
							t.Fatal("plan read used another installed controller")
						}
						return AssignmentPlan{Address: query.Address, ControllerSubjectID: pin.ControllerSubjectID,
							Generation: query.Generation, Revision: query.Revision, Targets: query.Latest.Targets, ControllerHomeAccountID: home}, nil
					}),
				},
			}
			reply, err := svc.ReadInstallationVaultWorkloadTarget(t.Context(), pin, state.Address, "app")
			if reads != 2 || status.Code(err) != tc.wantErr {
				t.Fatalf("target read after %d reads: %v, error %v", reads, reply, err)
			}
			if tc.withdrawn || tc.wantErr != codes.OK {
				if reply != nil {
					t.Fatal("withdrawn or uncertain target returned a declaration")
				}
			} else if reply.GetCurrent() == nil || reply.GetTarget().GetGeneration() != 1 || reply.GetTarget().GetRevision() != 4 {
				t.Fatalf("pinned assignment was not returned: %v", reply)
			}
		})
	}
}

type vaultDiscoveryRepository struct {
	AssignmentRepository
	projects func(account, subject, after string, limit int) ([]store.Address, error)
	targets  func(project store.Address, subject string) ([]store.AssignmentState, error)
}

func (r vaultDiscoveryRepository) ListInstallationControllerProjects(_ context.Context, account, subject, after string, limit int) ([]store.Address, error) {
	return r.projects(account, subject, after, limit)
}

func (r vaultDiscoveryRepository) ListControllerTargets(_ context.Context, project store.Address, subject string) ([]store.AssignmentState, error) {
	return r.targets(project, subject)
}

func vaultDiscoveryAssignment(t *testing.T, project store.Address, environment, home, target string) store.AssignmentState {
	t.Helper()
	address := project
	address.ApplicationID, address.EnvironmentID = "iap-00000000000000001", environment
	targets, digest, ok := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "workloads", TargetID: target}})
	if !ok {
		t.Fatal("invalid target fixture")
	}
	activated := time.Date(2026, 12, 16, 1, 0, 0, 0, time.UTC)
	record := &store.AssignmentRecord{Generation: 1, ControllerSubjectID: workloadDiscoveryPin.ControllerSubjectID, ControllerHomeAccountID: home,
		RequestedAt: activated.Add(-time.Minute), ActivatedAt: &activated, Targets: targets, TargetsDigest: digest}
	return store.AssignmentState{Address: address, Latest: record, Active: record, Current: &store.Snapshot{
		Revision: 4, NormalizationVersion: 1, CreatedAt: activated, Digest: "sha256:" + strings.Repeat("a", 64),
		Spec: []byte(`{"components":[{"componentId":"app","kind":"worker"}]}`),
	}}
}

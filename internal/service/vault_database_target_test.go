// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/store"
)

type databaseTargetEnrollment struct {
	workloadEnrollmentRepository
	record *store.WorkloadEnrollment
}

func (r *databaseTargetEnrollment) ReadWorkloadEnrollment(_ context.Context, address store.Address, cluster string) (*store.WorkloadEnrollment, error) {
	if r.record == nil || r.record.Address != address || r.record.ClusterID != cluster {
		return nil, nil
	}
	return r.record, nil
}

func TestReadInstallationDatabaseTargetRequiresCurrentRegisteredWorkload(t *testing.T) {
	pin := workloadDiscoveryPin
	project := store.Address{AccountID: "acc00000000000000002", ProjectID: "prj00000000000000001"}
	state := vaultDiscoveryAssignment(t, project, "ien-00000000000000001", pin.ControllerHomeAccountID, pin.TargetID)
	state.TrustedBuild.Mode = "base"
	state.TrustedBuild.RequiredPlatforms = []string{"linux/amd64"}
	now := time.Now().UTC().Truncate(time.Microsecond)
	record := &databaseTargetEnrollment{record: &store.WorkloadEnrollment{Address: applicationAddress(state.Address),
		ClusterID: "iori-kind", Audience: "https://openbao.example/workload", ServiceAccountID: "sva00000000000000003",
		ClientID: "soc00000000000000001", NativeSourceVersion: now, ExpiresAt: now.Add(time.Minute)}}
	registered, reads := true, 0
	s := &Service{workloadEnrollment: &workloadEnrollmentService{
		config: WorkloadEnrollmentConfig{ClusterID: record.record.ClusterID, Audience: record.record.Audience}, repo: record},
		registration: projectionTargetRegistration(func(_ context.Context, a store.Address) (bool, error) { return registered && a == state.Address, nil }),
		assignments: &assignments{
			repo: projectionTargetRepository{read: func(_ context.Context, a store.Address) (store.AssignmentState, error) {
				reads++
				if a != state.Address {
					t.Fatalf("unrelated target: %v", a)
				}
				return state, nil
			}},
			plans: projectionTargetPlanner(func(_ context.Context, q AssignmentPlanQuery) (AssignmentPlan, error) {
				return AssignmentPlan{Address: q.Address, ControllerSubjectID: pin.ControllerSubjectID,
					Generation: q.Generation, Revision: q.Revision, Targets: q.Latest.Targets, ControllerHomeAccountID: pin.ControllerHomeAccountID}, nil
			}),
		},
	}
	current, err := s.ReadInstallationDatabaseTarget(t.Context(), pin, state.Address, "app")
	if err != nil || reads != 2 || current.GetLiveWorkloadIdentity().GetServiceAccountId() != record.record.ServiceAccountID ||
		current.GetTrustedBuildState().GetMode() != "base" || current.GetCurrent().GetRevision() != state.Current.Revision {
		t.Fatalf("current role selection failed after %d assignment reads: %v %v", reads, err, current)
	}
	regular, err := s.ReadInstallationVaultWorkloadTarget(t.Context(), pin, state.Address, "app")
	if err != nil || regular == nil || regular.GetLiveWorkloadIdentity() != nil || regular.GetTrustedBuildState() != nil {
		t.Fatalf("ordinary projection expanded: %v %v", err, regular)
	}
	unavailable := func() {
		t.Helper()
		if target, err := s.ReadInstallationDatabaseTarget(t.Context(), pin, state.Address, "app"); err != nil || target != nil {
			t.Fatalf("unavailable enrollment escaped: %v %v", target, err)
		}
	}
	registered = false
	unavailable()
	registered = true
	state.TrustedBuild.TransitionOpen = true
	unavailable()
	state.TrustedBuild.TransitionOpen = false
	record.record.ExpiresAt = now.Add(-time.Minute)
	unavailable()
	record.record = nil
	unavailable()
}

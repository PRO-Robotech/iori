// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadplanapproval"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestDirectDeploymentApprovalFailureLog(t *testing.T) {
	output := captureDirectDeploymentApprovalLog(t)
	query := launchadmission.DirectDeploymentApprovalQuery{
		Namespace: "acc00000000000000001", EnvironmentID: "ien-00000000000000001",
		ProfileID: "private-profile", ProfileDigest: "private-profile-digest",
	}
	reads := 0
	plans := &loadedAssignmentLocalPlan{profile: query.ProfileID, preparation: &loadedWorkloadPlanPreparation{
		material: workloadplanapproval.MaterialConfig{ProfileDigest: query.ProfileDigest},
	}}
	plans.preparation.deploymentApproval = &assignmentDeploymentApproval{
		home: "acc00000000000000002", plans: plans,
		targets: preparationTargetReader(func(context.Context, string) (*ioriv1.ControllerTarget, error) {
			reads++
			return nil, errors.New("private target backend error")
		}),
	}
	workload := &loadedAssignmentInstallationWorkload{embedded: &loadedAssignmentEmbeddedWorkload{local: plans}}
	got, err := workload.resolveDirectDeployment(t.Context(), query)
	if got != nil || err != workloadfence.ErrUnavailable || reads != 1 {
		t.Fatalf("got approval %v, error %v, target reads %d", got, err, reads)
	}
	checkDirectDeploymentApprovalFailureLog(t, output, "target_read")
}

func TestDirectDeploymentApprovalFenceFailureLog(t *testing.T) {
	fixture := newManagedHTTPSRuntimeFixture(t)
	lookup := fixture.workload.deploymentApproval()
	lookup.images = struct{ deploymentrender.ImageSource }{}
	lookup.effect.Render = effectRendering{CarrierImage: fixture.target.Current.Spec.Components[0].Image, RunAsUser: 1000, RunAsGroup: 1000}
	query := launchadmission.DirectDeploymentApprovalQuery{
		Namespace: fixture.scope.Address.AccountID, ServiceAccount: fixture.scope.Address.ApplicationID,
		EnvironmentID: fixture.scope.Address.EnvironmentID, ProfileID: lookup.plans.profile, ProfileDigest: fixture.version.TargetsDigest,
		AssignmentGeneration: "1", Revision: "4",
	}
	for _, test := range []struct {
		name  string
		valid bool
		stage string
	}{
		{name: "valid opening with pending command", valid: true, stage: "fence_pending"},
		{name: "invalid opening with pending command", stage: "fence_read"},
	} {
		t.Run(test.name, func(t *testing.T) {
			output := captureDirectDeploymentApprovalLog(t)
			snapshot := fixture.fence
			snapshot.Pending = &workloadfence.Command{ID: "private pending command"}
			if !test.valid {
				snapshot.Sequence = 0
			}
			reads := 0
			lookup.journal = managedHTTPSFixtureJournal(func(_ context.Context, key workloadfence.Key, command string) (workloadfence.Snapshot, error) {
				reads++
				if key != snapshot.Key || command != "" {
					t.Fatal("unexpected fence query")
				}
				return workloadfence.Snapshot{Fence: &snapshot, ReadAt: time.Now()}, nil
			})
			got, err := fixture.workload.resolveDirectDeployment(t.Context(), query)
			if got != nil || err != workloadfence.ErrUnavailable || reads != 1 {
				t.Fatalf("got approval %v, error %v, fence reads %d", got, err, reads)
			}
			checkDirectDeploymentApprovalFailureLog(t, output, test.stage)
		})
	}
}

func captureDirectDeploymentApprovalLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	output := new(bytes.Buffer)
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(output, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return output
}

func checkDirectDeploymentApprovalFailureLog(t *testing.T, output *bytes.Buffer, stage string) {
	t.Helper()
	var record map[string]any
	if err := json.Unmarshal(output.Bytes(), &record); err != nil {
		t.Fatalf("expected exactly one structured approval failure record, got %q", output.String())
	}
	elapsed, ok := record["elapsed_ms"].(float64)
	_, timestamp := record["time"].(string)
	if len(record) != 5 || record["msg"] != "direct Deployment approval failed" || record["level"] != "WARN" ||
		record["stage"] != stage || !timestamp || !ok || elapsed < 0 {
		t.Fatalf("unexpected approval failure record %v", record)
	}
}

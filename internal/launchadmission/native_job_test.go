// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package launchadmission

import (
	"context"
	"errors"
	"maps"
	"slices"
	"testing"

	"github.com/PRO-Robotech/iori/internal/podshape"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestNativeJobAdmissionKeepsOneInitAndRegistersFinalExactPod(t *testing.T) {
	approval := testProtectedJobApproval()
	approval.Job.CreatorUID = "312d102a-a27e-48d7-8a5d-707b928e0a6e"
	const environment = "ien-0123456789abcdefg"
	var reads, writes int
	var unavailable bool
	h, err := NewNativeJobPodAdmission(testCarrier, approval.Job.CreatorUID, func(_ context.Context, query NativeJobPodQuery) (*DirectApproval, error) {
		reads++
		if query.Namespace != approval.Namespace || query.ServiceAccount != approval.ServiceAccount || query.JobName != approval.Job.Name ||
			query.JobUID != testJobUID || query.EnvironmentID != environment || query.ProfileDigest != approval.ProfileDigest ||
			query.LaunchPlanDigest != approval.LaunchPlanDigest || query.Revision != approval.Revision || unavailable {
			return nil, errors.New("native Job approval is unavailable")
		}
		return &approval, nil
	}, jobPodRegistrarFunc(func(_ context.Context, candidate JobPodRegistration) error {
		writes++
		if candidate.Creator != approval.Job.Creator || candidate.CreatorUID != approval.Job.CreatorUID || candidate.JobUID != testJobUID ||
			candidate.JobName != approval.Job.Name || candidate.Namespace != approval.Namespace || candidate.ServiceAccount != approval.ServiceAccount {
			t.Fatal("registered another Pod or Job identity")
		}
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	base := protectedJobPod(approval)
	base.Metadata.Labels = map[string]string{deploymentEnvironmentLabel: environment,
		"batch.kubernetes.io/controller-uid": testJobUID, "controller-uid": testJobUID}
	mutation := testRequest(base)
	mutation.User = installedJobCreator(approval)
	spoofed := mutation
	spoofed.User.UID = testJobUID
	assertDeniedDirect(t, h, NativeJobMutatePath, spoofed)
	for _, label := range []string{"batch.kubernetes.io/controller-uid", "controller-uid"} {
		foreign := base
		foreign.Metadata.Labels = maps.Clone(base.Metadata.Labels)
		foreign.Metadata.Labels[label] = approval.Job.CreatorUID
		substituted := testRequest(foreign)
		substituted.User = mutation.User
		assertDeniedDirect(t, h, NativeJobValidatePath, substituted)
	}
	if reads != 0 || writes != 0 {
		t.Fatal("an unauthorized request reached the owners")
	}
	out := call(t, h, NativeJobMutatePath, mutation)
	if !out.Allowed || out.PatchType != "JSONPatch" || writes != 0 {
		t.Fatalf("native Job mutation did not remain read-only: %+v", out)
	}
	final := applyDirectPatch(t, base, out.Patch)
	if len(final.Spec.InitContainers) != 1 || !slices.Equal(final.Spec.InitContainers[0].Args,
		workloaddelivery.InstallPrepareArgs(approval.MaterialDigest, true)) {
		t.Fatal("native Job lost the single federated launcher init")
	}
	validation := namedDirectRequest(final)
	validation.UID = "312d102a-a27e-48d7-8a5d-707b928e0a6f"
	validation.User = mutation.User
	out = call(t, h, NativeJobValidatePath, validation)
	if !out.Allowed || writes != 1 || out.AuditAnnotations[podshape.AuditAnnotationKeyForPod(final.Metadata.UID)] == "" {
		t.Fatalf("unconfirmed Job Pod admission: %+v", out)
	}
	validation.DryRun = true
	if out := call(t, h, NativeJobValidatePath, validation); !out.Allowed || writes != 1 || len(out.AuditAnnotations) != 0 {
		t.Fatalf("dry-run registered a real attempt: %+v", out)
	}
	validation.DryRun = false
	unavailable = true
	assertDeniedDirect(t, h, NativeJobValidatePath, validation)
	if writes != 1 {
		t.Fatal("a withdrawn Job registered another attempt")
	}
}

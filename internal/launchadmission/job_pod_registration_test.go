// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package launchadmission

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/podshape"
)

type jobPodRegistrarFunc func(context.Context, JobPodRegistration) error

func (f jobPodRegistrarFunc) RegisterJobPod(ctx context.Context, registration JobPodRegistration) error {
	return f(ctx, registration)
}

func TestProtectedJobPodRegistrationPrecedesLiveAllow(t *testing.T) {
	const admissionUID = "c122961d-b2cd-4b80-9734-218a76a50eb0"
	approval := testProtectedJobApproval()
	var received []JobPodRegistration
	var registrationErr error
	handler, err := New(Config{
		Namespaces: []string{approval.Namespace}, CarrierImage: testCarrier, DirectApprovals: []DirectApproval{approval},
		JobPodRegistrar: jobPodRegistrarFunc(func(ctx context.Context, candidate JobPodRegistration) error {
			if _, ok := ctx.Deadline(); !ok {
				t.Fatal("registration lost the admission request deadline")
			}
			received = append(received, candidate)
			return registrationErr
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	final := injectProtectedJobPod(t, handler, approval, protectedJobPod(approval))
	req := namedDirectRequest(final)
	req.UID, req.User = admissionUID, installedJobCreator(approval)

	dryRun := req
	dryRun.DryRun = true
	if out := call(t, handler, "/validate", dryRun); !out.Allowed || len(out.AuditAnnotations) != 0 || len(received) != 0 {
		t.Fatalf("dry-run or mutation registered a live attempt: %+v, calls=%d", out, len(received))
	}

	wrongName := req
	wrongName.Name = "different-pod"
	if out := call(t, handler, "/validate", wrongName); out.Allowed || len(out.AuditAnnotations) != 0 || len(received) != 0 {
		t.Fatalf("mismatched final name registered an attempt: %+v, calls=%d", out, len(received))
	}

	digest, err := podshape.FinalCreate(req.Object)
	if err != nil {
		t.Fatal(err)
	}
	want := JobPodRegistration{
		Namespace: approval.Namespace, ServiceAccount: approval.ServiceAccount, JobName: approval.Job.Name, JobUID: testJobUID,
		PodName: "worker", PodUID: final.Metadata.UID, AdmissionUID: admissionUID, ShapeDigest: digest,
		ProfileID: approval.ProfileID, ProfileDigest: approval.ProfileDigest, LaunchPlanDigest: approval.LaunchPlanDigest,
		AssignmentGeneration: approval.AssignmentGeneration, Revision: approval.Revision,
		Creator: approval.Job.Creator, CreatorUID: approval.Job.CreatorUID,
	}
	if out := call(t, handler, "/validate", req); !out.Allowed || len(received) != 1 || received[0] != want ||
		out.AuditAnnotations[podshape.AuditAnnotationKeyForPod(final.Metadata.UID)] != digest {
		t.Fatalf("receipt and audit are not bound to the exact inspected CREATE: %+v, calls=%+v", out, received)
	}

	registrationErr = errors.New("private PostgreSQL confirmation error")
	if out := call(t, handler, "/validate", req); out.Allowed || out.Status == nil || out.Status.Code != http.StatusServiceUnavailable ||
		strings.Contains(out.Status.Message, registrationErr.Error()) || len(out.AuditAnnotations) != 0 ||
		len(received) != 2 || received[1] != want {
		t.Fatalf("an uncertain registration authorized a Job Pod: %+v, calls=%+v", out, received)
	}
}

func TestProtectedJobPodRegistrationRequiresInstalledCreatorUID(t *testing.T) {
	approval := testProtectedJobApproval()
	approval.Job.CreatorUID = ""
	_, err := New(Config{
		Namespaces: []string{approval.Namespace}, CarrierImage: testCarrier, DirectApprovals: []DirectApproval{approval},
		JobPodRegistrar: jobPodRegistrarFunc(func(context.Context, JobPodRegistration) error { return nil }),
	})
	if err == nil {
		t.Fatal("an installation without an exact creator UID enabled Job Pod registration")
	}
}

func TestProtectedJobPodRegistrationRejectsVaultSidecar(t *testing.T) {
	approval := testProtectedJobApproval()
	handler, err := New(Config{
		Namespaces: []string{approval.Namespace}, CarrierImage: testCarrier, DirectApprovals: []DirectApproval{approval},
		JobPodRegistrar: jobPodRegistrarFunc(func(context.Context, JobPodRegistration) error {
			t.Fatal("a Job Pod with a Vault init container reached registration")
			return nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	final := injectProtectedJobPod(t, handler, approval, protectedJobPod(approval))
	legacy := podFixture(true, false)
	final.Spec.InitContainers = append(final.Spec.InitContainers, legacy.Spec.InitContainers[0])
	req := namedDirectRequest(final)
	req.User = installedJobCreator(approval)
	assertDeniedDirect(t, handler, "/validate", req)
}

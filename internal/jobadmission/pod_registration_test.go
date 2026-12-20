// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobadmission

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

type podRegistrationFixture struct {
	*evidence
	template  json.RawMessage
	records   int
	job       jobledger.PodAdmissionJob
	candidate jobledger.PodAttemptCandidate
}

func (f *podRegistrationFixture) ReadRunTemplate(_ context.Context, ticket jobledger.Ticket, uid string) (json.RawMessage, error) {
	if f.reservation.Ticket != ticket || f.reservation.Object.UID != uid {
		return nil, jobledger.ErrDenied
	}
	return f.template, nil
}

func (f *podRegistrationFixture) RegisterPodAttempt(_ context.Context, job jobledger.PodAdmissionJob, pod jobledger.PodAttemptCandidate) error {
	f.records++
	f.job, f.candidate = job, pod
	return nil
}

func newPodRegistrationFixture(t *testing.T) (*podRegistrationFixture, PodRegistrationConfig, launchadmission.JobPodRegistration) {
	t.Helper()
	proof := startEvidence()
	entry := proof.reservation
	const application = "iap-0123456789abcdefg"
	const nativeUID = "3094aaef-e365-45a0-9e89-8e17055d0542"
	entry.Ticket.Scope.Address.ApplicationID = application
	entry.Ticket.Key.Address.ApplicationID = application
	entry.Ticket.Slot.Name = jobledger.JobName(entry.Ticket.Key)
	entry.Admission.Gate.Scope = entry.Ticket.Scope
	entry.State, entry.Object = jobledger.Created, jobledger.Physical{UID: nativeUID, Kind: jobledger.PhysicalRun}
	job := nativeJob(false)
	template := objectAt(job, "spec", "template")
	objectAt(template, "metadata")["annotations"] = document{
		launchadmission.ProfileAnnotation: "job-profile", launchadmission.ProfileDigestAnnotation: testDigest,
		launchadmission.LaunchPlanAnnotation: testDigest, launchadmission.GenerationAnnotation: "3", launchadmission.RevisionAnnotation: "4",
		workloaddelivery.ModeAnnotation: workloaddelivery.ModeKanameJWT, workloaddelivery.ConfigMapAnnotation: "job-material",
		workloaddelivery.MaterialDigestAnnotation: testDigest, workloaddelivery.SubjectAudienceAnnotation: "https://owner.example/job-profile",
		workloaddelivery.FederationAudienceAnnotation: "https://iam.example",
		workloaddelivery.DurableJobPrepareAnnotation:  workloaddelivery.DurableJobPrepareProfile,
	}
	spec := objectAt(template, "spec")
	spec["serviceAccountName"] = application
	spec["serviceAccount"] = application
	spec["containers"].([]any)[0].(document)["command"] = []string{"/opt/iori-launch-bin/iori-launch"}
	raw, err := json.Marshal(template)
	if err != nil {
		t.Fatal(err)
	}
	cfg := PodRegistrationConfig{Scope: entry.Ticket.Scope, ClusterID: entry.Ticket.Slot.ClusterID,
		NamespaceUID: entry.Ticket.Slot.NamespaceUID, ControllerID: entry.Ticket.ControllerID,
		ActivationID: "2c4a76ae-85e3-44b5-930e-64540088ea96", AdmissionProfileDigest: "sha256:" + strings.Repeat("2", 64)}
	candidate := launchadmission.JobPodRegistration{Namespace: entry.Ticket.Slot.Namespace, ServiceAccount: application,
		JobName: entry.Ticket.Slot.Name, JobUID: nativeUID, PodName: "worker-fjcxz", PodUID: "73ad3e02-2137-474c-82a1-4ae6d7021286",
		AdmissionUID: "c122961d-b2cd-4b80-9734-218a76a50eb0", ShapeDigest: testDigest,
		ProfileID: "job-profile", ProfileDigest: testDigest, LaunchPlanDigest: testDigest, AssignmentGeneration: "3", Revision: "4",
		Creator: "system:serviceaccount:kube-system:job-controller", CreatorUID: "native-job-controller"}
	return &podRegistrationFixture{evidence: proof, template: raw}, cfg, candidate
}

func TestPodRegistrationOwnerBindsTheIndependentJobAndCoverage(t *testing.T) {
	for _, test := range []struct {
		name  string
		alter func(*podRegistrationFixture, *launchadmission.JobPodRegistration)
	}{
		{name: "bound Job"},
		{name: "unresolved native Job", alter: func(f *podRegistrationFixture, _ *launchadmission.JobPodRegistration) {
			f.reservation.State = jobledger.Reserved
		}},
		{name: "stale revision", alter: func(_ *podRegistrationFixture, p *launchadmission.JobPodRegistration) { p.Revision = "5" }},
		{name: "foreign workload profile", alter: func(_ *podRegistrationFixture, p *launchadmission.JobPodRegistration) {
			p.ProfileDigest = "sha256:" + strings.Repeat("4", 64)
		}},
		{name: "unavailable plan authority", alter: func(f *podRegistrationFixture, _ *launchadmission.JobPodRegistration) {
			f.templateErr = jobledger.ErrUnavailable
		}},
		{name: "closed gate", alter: func(f *podRegistrationFixture, _ *launchadmission.JobPodRegistration) {
			f.activationErr = jobledger.ErrStale
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture, cfg, pod := newPodRegistrationFixture(t)
			if test.alter != nil {
				test.alter(fixture, &pod)
			}
			registrar, err := NewPodRegistrationOwner(cfg, fixture, fixture, fixture.evidence)
			if err != nil {
				t.Fatal(err)
			}
			err = registrar.RegisterJobPod(t.Context(), pod)
			if test.alter == nil {
				if err != nil || fixture.records != 1 || fixture.job.ActivationID != cfg.ActivationID ||
					fixture.job.ProfileDigest != cfg.AdmissionProfileDigest || fixture.job.Ticket != fixture.reservation.Ticket ||
					fixture.candidate.ShapeDigest != pod.ShapeDigest || fixture.candidate.PodUID != pod.PodUID || fixture.candidate.AdmissionUID != pod.AdmissionUID {
					t.Fatalf("exact registration returned %v, records %d", err, fixture.records)
				}
			} else if (!errors.Is(err, jobledger.ErrDenied) && !errors.Is(err, jobledger.ErrStale) && !errors.Is(err, jobledger.ErrUnavailable)) || fixture.records != 0 {
				t.Fatalf("unconfirmed candidate returned %v, records %d", err, fixture.records)
			}
		})
	}
}

func TestPodRegistrationOwnerRequiresVerifiedSelectedManifestForAnImageIndex(t *testing.T) {
	fixture, cfg, pod := newPodRegistrationFixture(t)
	template, valid := ReadProtectedTemplate(fixture.template, pod.ServiceAccount)
	if !valid {
		t.Fatal("fixture has no protected manifest")
	}
	fixture.reservation.Ticket.ImageDigest = "sha256:" + strings.Repeat("5", 64)
	if fixture.reservation.Ticket.ImageDigest == template.Image.Digest {
		t.Fatal("fixture does not distinguish the declaration and selected manifest")
	}
	registrar, err := NewPodRegistrationOwner(cfg, fixture, fixture, fixture.evidence)
	if err != nil {
		t.Fatal(err)
	}
	fixture.templateErr = jobledger.ErrDenied
	if err := registrar.RegisterJobPod(t.Context(), pod); !errors.Is(err, jobledger.ErrDenied) || fixture.records != 0 {
		t.Fatalf("unverified manifest reached Pod registration: %v", err)
	}
	fixture.templateErr = nil
	if err := registrar.RegisterJobPod(t.Context(), pod); err != nil || fixture.records != 1 {
		t.Fatalf("approved selected manifest did not reach exact Pod registration: %v", err)
	}
}

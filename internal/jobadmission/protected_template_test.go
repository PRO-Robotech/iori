// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobadmission

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestProtectedJobCreateRequiresFederatedLauncherBeforeVerify(t *testing.T) {
	evidence := startEvidence()
	config := testConfig(evidence)
	config.ProtectedLaunch = true
	var verified int
	selected := strings.Replace(testRunImage, testDigest, "sha256:"+strings.Repeat("9", 64), 1)
	config.RunTemplates = protectedTemplateVerifier(func(_ context.Context, ticket jobledger.Ticket, raw json.RawMessage) error {
		if ticket != evidence.reservation.Ticket || !bytes.Contains(raw, []byte(selected)) {
			return jobledger.ErrDenied
		}
		verified++
		return nil
	})
	handler := newTestHandler(t, config)
	job := nativeJob(false)
	checkReview(t, handler, jobRequest("CREATE", "", config.Writer, job, nil), false, 403)
	if verified != 0 {
		t.Fatal("unprotected template reached the authority")
	}
	template := objectAt(job, "spec", "template")
	annotations := document{
		launchadmission.ProfileAnnotation: "job-profile", launchadmission.ProfileDigestAnnotation: testDigest,
		launchadmission.LaunchPlanAnnotation: testDigest, launchadmission.GenerationAnnotation: "3", launchadmission.RevisionAnnotation: "4",
		workloaddelivery.ModeAnnotation: workloaddelivery.ModeKanameJWT, workloaddelivery.ConfigMapAnnotation: "job-material",
		workloaddelivery.MaterialDigestAnnotation: testDigest, workloaddelivery.SubjectAudienceAnnotation: "https://owner.example/job-profile",
		workloaddelivery.FederationAudienceAnnotation: "https://iam.example",
		workloaddelivery.DurableJobPrepareAnnotation:  workloaddelivery.DurableJobPrepareProfile,
	}
	objectAt(template, "metadata")["annotations"] = annotations
	app := objectAt(template, "spec")["containers"].([]any)[0].(document)
	app["command"] = []string{"/opt/iori-launch-bin/iori-launch"}
	app["image"] = selected
	checkReview(t, handler, jobRequest("CREATE", "", config.Writer, job, nil), false, 403)
	if verified != 0 {
		t.Fatal("legacy Job template reached the authority")
	}
	annotations[workloaddelivery.DurableJobPrepareAnnotation] = workloaddelivery.DurableJobPrepareProfile
	checkReview(t, handler, jobRequest("CREATE", "", config.Writer, job, nil), true, 0)
	entry := evidence.reservation
	entry.Admission.PolicyGeneration, entry.Admission.PolicyID, entry.Admission.PolicyRevision = 2, "builder", "p2"
	entry.Admission.PolicyDigest, entry.Admission.ManifestDigest = testDigest, "sha256:"+strings.Repeat("9", 64)
	entry.Admission.UsableUntil = time.Now().Add(time.Minute).UTC().Truncate(time.Microsecond)
	checkReview(t, handler, jobRequest("CREATE", "", config.Writer, job, nil), false, 403)
	var trustedCalls int
	var activatedCalls int
	config.RunTemplates = bothTemplateVerifiers{protectedTemplateVerifier: config.RunTemplates.(protectedTemplateVerifier),
		trusted: func(_ context.Context, actual jobledger.Entry, raw json.RawMessage) error {
			trustedCalls++
			if actual != *entry || !bytes.Contains(raw, []byte(selected)) {
				return jobledger.ErrDenied
			}
			return nil
		}, activated: func(_ context.Context, actual jobledger.Entry, _ json.RawMessage) error {
			activatedCalls++
			if actual.Admission.Trusted() || actual.Admission.ActivationBundleDigest != testDigest {
				return jobledger.ErrDenied
			}
			return nil
		}}
	handler = newTestHandler(t, config)
	checkReview(t, handler, jobRequest("CREATE", "", config.Writer, job, nil), true, 0)
	entry.Admission.UsableUntil = time.Now().Add(-time.Second).UTC().Truncate(time.Microsecond)
	checkReview(t, handler, jobRequest("CREATE", "", config.Writer, job, nil), false, 403)
	if trustedCalls != 1 {
		t.Fatalf("trusted verifier called %d times, want 1", trustedCalls)
	}
	entry.Admission = jobledger.PolicyAdmission{Gate: entry.Admission.Gate, PolicyGeneration: 3, ActivationBundleDigest: testDigest}
	checkReview(t, handler, jobRequest("CREATE", "", config.Writer, job, nil), false, 403)
	evidence.activation = testDigest
	checkReview(t, handler, jobRequest("CREATE", "", config.Writer, job, nil), true, 0)
	if activatedCalls != 2 {
		t.Fatalf("accepted base transition checked %d live pins, want 2", activatedCalls)
	}
	annotations[workloaddelivery.FederationAudienceAnnotation] = annotations[workloaddelivery.SubjectAudienceAnnotation]
	checkReview(t, handler, jobRequest("CREATE", "", config.Writer, job, nil), false, 403)
	if verified != 1 {
		t.Fatalf("verified %d templates, want only the exact federated launcher", verified)
	}
}

type protectedTemplateVerifier func(context.Context, jobledger.Ticket, json.RawMessage) error

func (verify protectedTemplateVerifier) VerifyRunTemplate(ctx context.Context, ticket jobledger.Ticket, raw json.RawMessage) error {
	return verify(ctx, ticket, raw)
}

type bothTemplateVerifiers struct {
	protectedTemplateVerifier
	trusted   func(context.Context, jobledger.Entry, json.RawMessage) error
	activated func(context.Context, jobledger.Entry, json.RawMessage) error
}

func (v bothTemplateVerifiers) VerifyActivatedRunTemplate(ctx context.Context, entry jobledger.Entry, raw json.RawMessage) error {
	return v.activated(ctx, entry, raw)
}

func (v bothTemplateVerifiers) VerifyTrustedRunTemplate(ctx context.Context, entry jobledger.Entry, raw json.RawMessage) error {
	return v.trusted(ctx, entry, raw)
}

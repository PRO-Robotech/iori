// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobplatform

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

var testManifest = "sha256:" + strings.Repeat("b", 64)

func TestProtectedJobPlanRequiresSelectedManifestAndExactPair(t *testing.T) {
	query, ticket := testQuery(t)
	image := "registry.example/team/job@" + testManifest
	for _, test := range []struct {
		name, manifest, templateImage string
		generation                    int64
		expected                      error
	}{
		{name: "selected OCI index member", manifest: testManifest, templateImage: image, generation: ticket.Pair.Generation},
		{name: "different reported manifest", manifest: jobDigest, templateImage: image, generation: ticket.Pair.Generation, expected: jobledger.ErrUnavailable},
		{name: "different repository", manifest: testManifest, templateImage: "registry.example/team/other@" + testManifest,
			generation: ticket.Pair.Generation, expected: jobledger.ErrUnavailable},
		{name: "different pair", manifest: testManifest, templateImage: image, generation: ticket.Pair.Generation + 1, expected: jobledger.ErrUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			templateTicket := ticket
			templateTicket.Pair.Generation = test.generation
			template := protectedTemplateFixture(t, templateTicket, test.templateImage, false)
			client := authorityClientWithMode(t, ownerPeer, true, func(raw []byte) any {
				requestFields(t, raw, readProtectedPlan)
				return decision(raw, readProtectedPlan, planReply{Slot: mustJSON(t, slotWire(ticket.Slot)), ImageDigest: jobDigest,
					ManifestDigest: test.manifest, PodTemplate: template})
			})
			actual, err := client.ReadJobPlan(t.Context(), query)
			if !errors.Is(err, test.expected) {
				t.Fatalf("read = %v, want %v", err, test.expected)
			}
			if err == nil && (actual.Plan.ImageDigest != ticket.ImageDigest || !bytes.Contains(actual.Plan.PodTemplate, []byte(image))) {
				t.Fatalf("plan lost declared image digest or selected manifest: %+v", actual.Plan)
			}
		})
	}
}

func TestProtectedJobAdmissionRequiresSealedTemplateAndSelectedImage(t *testing.T) {
	_, ticket := testQuery(t)
	image := "registry.example/team/job@" + testManifest
	before := protectedTemplateFixture(t, ticket, image, false)
	canonical, ok := canonicalObject(before, maxPlanTemplate)
	if !ok {
		t.Fatal("invalid pre-default template fixture")
	}
	ticket.ChangeDigest = sha256Digest(canonical)
	after := protectedTemplateFixture(t, ticket, image, true)
	substituted := protectedTemplateFixture(t, ticket, jobImage, true)
	otherProfile := bytes.ReplaceAll(after, []byte(`"profile-one"`), []byte(`"profile-two"`))
	for _, test := range []struct {
		name          string
		native, proof json.RawMessage
		expected      error
	}{
		{name: "selected manifest and owned seal", native: after, proof: before},
		{name: "approved response with a replaced input seal", native: after, proof: substituted, expected: jobledger.ErrUnavailable},
		{name: "final template switches image to declared index", native: substituted, proof: before, expected: jobledger.ErrDenied},
		{name: "final template switches delivery profile", native: otherProfile, proof: before, expected: jobledger.ErrDenied},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := authorityClientWithMode(t, ownerPeer, true, func(raw []byte) any {
				request := requestFields(t, raw, verifyProtected)
				input := request["input"].(map[string]any)
				digest, ok := exactTemplateDigest(test.native)
				if !ok || input["templateDigest"] != digest || input["jobUid"] != "exact-job-uid" ||
					input["ticket"].(map[string]any)["changeDigest"] != ticket.ChangeDigest || bytes.Contains(raw, []byte(image)) {
					t.Error("request omitted the exact native template digest or sent raw template data")
				}
				return decision(raw, verifyProtected, map[string]json.RawMessage{"podTemplate": test.proof})
			})
			if err := client.VerifyRunTemplate(t.Context(), ticket, test.native); !errors.Is(err, test.expected) {
				t.Fatalf("verify = %v, want %v", err, test.expected)
			}
		})
	}
	client := authorityClientWithMode(t, ownerPeer, true, func(raw []byte) any {
		t.Error("unrecognized launcher shape reached the protected Job authority")
		return nil
	})
	if err := client.VerifyRunTemplate(t.Context(), ticket, testPodTemplate("")); !errors.Is(err, jobledger.ErrDenied) {
		t.Fatalf("unprotected template returned %v", err)
	}
}

func protectedTemplateFixture(t *testing.T, ticket jobledger.Ticket, image string, native bool) json.RawMessage {
	t.Helper()
	meta := map[string]any{"annotations": map[string]string{
		launchadmission.ProfileAnnotation: "profile-one", launchadmission.ProfileDigestAnnotation: jobDigest,
		launchadmission.LaunchPlanAnnotation: jobDigest, launchadmission.GenerationAnnotation: strconv.FormatInt(ticket.Pair.Generation, 10),
		launchadmission.RevisionAnnotation: strconv.FormatInt(ticket.Pair.Revision, 10), workloaddelivery.ModeAnnotation: workloaddelivery.ModeKanameJWT,
		workloaddelivery.ConfigMapAnnotation: "job-config", workloaddelivery.MaterialDigestAnnotation: jobDigest,
		workloaddelivery.SubjectAudienceAnnotation: "https://delivery.example/profile-one", workloaddelivery.FederationAudienceAnnotation: "https://iam.example",
		workloaddelivery.DurableJobPrepareAnnotation: workloaddelivery.DurableJobPrepareProfile,
	}}
	if native {
		meta["labels"] = map[string]string{"batch.kubernetes.io/controller-uid": "exact-job-uid"}
	}
	return mustJSON(t, map[string]any{"metadata": meta, "spec": map[string]any{
		"restartPolicy": "Never", "serviceAccountName": ticket.Key.Address.ApplicationID, "automountServiceAccountToken": false,
		"containers": []map[string]any{{"name": "app", "image": image, "command": []string{"/opt/iori-launch-bin/iori-launch"}}},
	}})
}

func mustJSON(t *testing.T, value any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

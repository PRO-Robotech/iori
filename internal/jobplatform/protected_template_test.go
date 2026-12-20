// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobplatform

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const nativeTemplateJobUID = "313d102a-a27e-48d7-8a5d-707b928e0a6e"

func TestExpectedProtectedJobTemplateDigest(t *testing.T) {
	ticket, sealed, native := protectedNativeTemplateFixture(t)
	want, ok := exactTemplateDigest(native)
	if !ok {
		t.Fatal("invalid native template fixture")
	}
	got, err := ExpectedProtectedJobTemplateDigest(sealed, ticket, nativeTemplateJobUID)
	if err != nil || got != want {
		t.Fatalf("native Job template digest = %q, %v; want %q", got, err, want)
	}
	changedUID := "27d036e6-c77e-4f0e-925b-48ac0590ac37"
	changed, err := ExpectedProtectedJobTemplateDigest(sealed, ticket, changedUID)
	wantChanged, ok := exactTemplateDigest([]byte(strings.ReplaceAll(string(native), nativeTemplateJobUID, changedUID)))
	if err != nil || !ok || changed != wantChanged || changed == got {
		t.Fatalf("allocated UID did not change the exact native template commitment: %q, %v", changed, err)
	}
}

func TestExpectedProtectedJobTemplateDigestRejectsUnsealedAndUnsupportedInputs(t *testing.T) {
	ticket, sealed, _ := protectedNativeTemplateFixture(t)
	for _, test := range []struct {
		name     string
		from, to string
		reseal   bool
	}{
		{"different original command args", "literal", "edited", false},
		{"different assignment generation", fmt.Sprintf(`%q:%q`, launchadmission.GenerationAnnotation, fmt.Sprint(ticket.Pair.Generation)),
			fmt.Sprintf(`%q:%q`, launchadmission.GenerationAnnotation, fmt.Sprint(ticket.Pair.Generation+1)), true},
		{"injected volume", `"emptyDir":{}`, `"hostPath":{"path":"/"}`, true},
		{"host network field", `"enableServiceLinks":false`, `"enableServiceLinks":false,"hostNetwork":true`, true},
		{"extra container field", `"name":"app"`, `"name":"app","resources":{}`, true},
		{"manually supplied Job label", `"iori":"managed"`, `"iori":"managed","job-name":"forged"`, true},
		{"manually supplied template timestamp", `"metadata":{"annotations":`, `"metadata":{"creationTimestamp":"2026-12-07T02:31:00Z","annotations":`, true},
		{"wrong ServiceAccount", ticket.Key.Address.ApplicationID, "default", true},
		{"wrong initializer", `"--install"`, `"--prepare-values"`, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := json.RawMessage(strings.Replace(string(sealed), test.from, test.to, 1))
			if string(changed) == string(sealed) {
				t.Fatal("fixture mutation changed nothing")
			}
			query := ticket
			if test.reseal {
				canonical, ok := canonicalObject(changed, maxPlanTemplate)
				if !ok {
					t.Fatal("fixture mutation returned invalid JSON")
				}
				query.ChangeDigest = sha256Digest(canonical)
			}
			if got, err := ExpectedProtectedJobTemplateDigest(changed, query, nativeTemplateJobUID); got != "" || !errors.Is(err, jobledger.ErrDenied) {
				t.Fatalf("unsupported Job template got digest %q, error %v", got, err)
			}
		})
	}
	if got, err := ExpectedProtectedJobTemplateDigest(sealed, ticket, "not-a-job-uid"); got != "" || !errors.Is(err, jobledger.ErrDenied) {
		t.Fatalf("invalid native UID got digest %q, error %v", got, err)
	}
	ticket.Slot.Name = "iori-job-" + strings.Repeat("a", 52)
	if got, err := ExpectedProtectedJobTemplateDigest(sealed, ticket, nativeTemplateJobUID); got != "" || !errors.Is(err, jobledger.ErrDenied) {
		t.Fatalf("foreign native Job name got digest %q, error %v", got, err)
	}
}

func protectedNativeTemplateFixture(t *testing.T) (jobledger.Ticket, json.RawMessage, json.RawMessage) {
	t.Helper()
	_, ticket := testQuery(t)
	return protectedNativeTemplateForTicket(t, ticket)
}

func protectedNativeTemplateForTicket(t *testing.T, ticket jobledger.Ticket) (jobledger.Ticket, json.RawMessage, json.RawMessage) {
	t.Helper()
	app := ticket.Key.Address.ApplicationID
	image := "registry.example/team/job@" + testManifest
	carrier := "registry.example/team/carrier@" + jobDigest
	const identity = `{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},"readOnlyRootFilesystem":true,"runAsGroup":10001,"runAsNonRoot":true,"runAsUser":10001}`
	const args = `["--","/app","literal $$(MODE)","<данные>",""]`
	annotations := mustJSON(t, map[string]string{
		launchadmission.ProfileAnnotation: "once", launchadmission.ProfileDigestAnnotation: jobDigest, launchadmission.LaunchPlanAnnotation: jobDigest,
		launchadmission.GenerationAnnotation: fmt.Sprint(ticket.Pair.Generation), launchadmission.RevisionAnnotation: fmt.Sprint(ticket.Pair.Revision),
		workloaddelivery.ModeAnnotation: workloaddelivery.ModeKanameJWT, workloaddelivery.ConfigMapAnnotation: "once-config",
		workloaddelivery.MaterialDigestAnnotation: jobDigest, workloaddelivery.SubjectAudienceAnnotation: "https://delivery.example/once",
		workloaddelivery.FederationAudienceAnnotation: "https://iam.example",
		workloaddelivery.DurableJobPrepareAnnotation:  workloaddelivery.DurableJobPrepareProfile,
	})
	sealed := json.RawMessage(fmt.Sprintf(`{
		"metadata":{"annotations":%s,"labels":{"iori":"managed"}},
		"spec":{
			"automountServiceAccountToken":false,"enableServiceLinks":false,"restartPolicy":"Never",
			"os":{"name":"linux"},"runtimeClassName":"protected","serviceAccountName":%q,
			"nodeSelector":{"kubernetes.io/arch":"amd64","kubernetes.io/os":"linux"},
			"securityContext":{"fsGroup":10001,"seccompProfile":{"type":"RuntimeDefault"}},
			"volumes":[{"name":"launcher-bin","emptyDir":{}}],
			"initContainers":[{"name":"iori-launch-init","image":%q,"command":["/iori-launch"],"args":["--install"],
				"securityContext":%s,"volumeMounts":[{"name":"launcher-bin","mountPath":"/out"}]}],
			"containers":[{"name":"app","image":%q,"command":["/opt/iori-launch-bin/iori-launch"],"args":%s,
				"securityContext":%s,"volumeMounts":[{"name":"launcher-bin","mountPath":"/opt/iori-launch-bin","readOnly":true}]}]
		}
	}`, annotations, app, carrier, identity, image, args, identity))
	canonical, ok := canonicalObject(sealed, maxPlanTemplate)
	if !ok {
		t.Fatal("invalid approved template fixture")
	}
	ticket.ChangeDigest = sha256Digest(canonical)
	// Full Kubernetes v1.34.13+k3s1 Job PodTemplate shape specified by the
	// batch defaulter, Pod conversions and Job auto-selector strategy. The E3
	// harness similarly binds both native Job name and UID label spellings.
	native := json.RawMessage(fmt.Sprintf(`{
		"metadata":{"annotations":%s,"labels":{"iori":"managed","batch.kubernetes.io/job-name":%q,
			"job-name":%q,"batch.kubernetes.io/controller-uid":%q,"controller-uid":%q}},
		"spec":{
			"automountServiceAccountToken":false,"enableServiceLinks":false,"restartPolicy":"Never",
			"os":{"name":"linux"},"runtimeClassName":"protected","serviceAccountName":%q,"serviceAccount":%q,
			"dnsPolicy":"ClusterFirst","schedulerName":"default-scheduler","terminationGracePeriodSeconds":30,
			"nodeSelector":{"kubernetes.io/arch":"amd64","kubernetes.io/os":"linux"},
			"securityContext":{"fsGroup":10001,"seccompProfile":{"type":"RuntimeDefault"}},
			"volumes":[{"name":"launcher-bin","emptyDir":{}}],
			"initContainers":[{"name":"iori-launch-init","image":%q,"command":["/iori-launch"],"args":["--install"],
				"imagePullPolicy":"IfNotPresent","terminationMessagePath":"/dev/termination-log","terminationMessagePolicy":"File","resources":{},
				"securityContext":%s,"volumeMounts":[{"name":"launcher-bin","mountPath":"/out"}]}],
			"containers":[{"name":"app","image":%q,"command":["/opt/iori-launch-bin/iori-launch"],"args":%s,
				"imagePullPolicy":"IfNotPresent","terminationMessagePath":"/dev/termination-log","terminationMessagePolicy":"File","resources":{},
				"securityContext":%s,"volumeMounts":[{"name":"launcher-bin","mountPath":"/opt/iori-launch-bin","readOnly":true}]}]
		}
	}`, annotations, ticket.Slot.Name, ticket.Slot.Name, nativeTemplateJobUID, nativeTemplateJobUID, app, app, carrier, identity, image, args, identity))
	return ticket, canonical, native
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/iori/internal/podshape"
)

const (
	jobProvenanceName       = "iori-job-e7e3434cd5836230079d2fe18cff871d63cd27fca491722fe3c4"
	jobProvenanceUID        = "af9b74c2-e9a3-4ba8-9abc-6f4127d10481"
	jobProvenanceOtherUID   = "b4cfba02-2537-4ef4-ad39-ecea0568f5bf"
	jobProvenanceCreator    = "system:serviceaccount:kube-system:job-controller"
	jobProvenanceCreatorUID = "job-controller-service-account"
	jobTrackingMetadata     = `"finalizers":["` + podshape.JobTrackingFinalizer + `"],`
)

func TestVerifyRegisteredJobLaunchRequiresThePersistedAdmittedPod(t *testing.T) {
	for _, test := range []struct {
		name, old, replacement string
		want                   error
	}{
		{name: "exact Pod"},
		{name: "other Job UID", old: jobProvenanceUID, replacement: jobProvenanceOtherUID, want: ErrPodProvenanceMismatch},
		{name: "changed admission shape", old: jobTrackingMetadata, replacement: "", want: ErrPodShapeMismatch},
		{name: "terminal Pod", old: `"Pending"`, replacement: `"Succeeded"`, want: ErrPodProvenanceMismatch},
	} {
		t.Run(test.name, func(t *testing.T) {
			q, responses, _ := admittedJobPodFixture(t)
			const serviceAccountUID = "67e8700e-25d2-4904-8db8-08009ff20684"
			for _, index := range []int{1, 3} {
				mutateJobFixture(t, &responses[index].body, string(q.ServiceAccountUID), serviceAccountUID)
			}
			digest, err := podshape.Persisted([]byte(responses[2].body))
			if err != nil {
				t.Fatal(err)
			}
			if test.old != "" {
				mutateJobFixture(t, &responses[2].body, test.old, test.replacement)
			}
			reader, calls := provenanceReaderFixture(t, responses, nil)
			owner := OwnerReference{APIVersion: "batch/v1", Kind: "Job", Controller: true, Name: q.JobName, UID: jobProvenanceUID}
			verified := false
			got, err := reader.VerifyRegisteredJobLaunch(t.Context(), PodProvenanceQuery{
				Name: q.Name, UID: q.UID, ResourceVersion: q.ResourceVersion, ServiceAccountName: q.ServiceAccountName,
				ServiceAccountUID: serviceAccountUID, Owner: owner, FinalCreateDigest: digest,
			}, func(json.RawMessage) error { verified = true; return nil })
			if !errors.Is(err, test.want) {
				t.Fatalf("live registered provenance = %v, want %v", err, test.want)
			}
			if test.want == nil && (!verified || calls.Load() != 5 || got.Controller != owner || got.TemplateDigest != digest) {
				t.Fatal("exact registration did not verify with both closing identity reads")
			}
			if test.want != nil && (verified || got.Pod.UID != "") {
				t.Fatal("ineligible Pod obtained launch provenance")
			}
		})
	}
}

func TestVerifyAdmittedJobLaunchUsesOneBoundPodReadDuringInit(t *testing.T) {
	for _, test := range []struct {
		phase      PodPhase
		creatorUID string
	}{
		{phase: PodPending, creatorUID: jobProvenanceCreatorUID},
		{phase: PodRunning},
	} {
		t.Run(string(test.phase), func(t *testing.T) {
			query, responses, event := admittedJobPodFixture(t)
			query.CreatorUID = test.creatorUID
			if test.phase == PodRunning {
				mutateJobFixture(t, &responses[2].body, `"phase":"Pending"`, `"phase":"Running"`)
				mutateJobFixture(t, &responses[2].body, `"running":{}`, `"terminated":{"exitCode":0}`)
			}
			if test.creatorUID == "" {
				mutateJobFixture(t, &event, fmt.Sprintf(`"uid":%q,`, jobProvenanceCreatorUID), "")
			}
			var credentials atomic.Int32
			reader, requests := provenanceReaderFixture(t, responses, func(cfg *PodProvenanceConfig) {
				cfg.Credentials = func(context.Context) (string, error) {
					credentials.Add(1)
					return "test-reader", nil
				}
			})
			verified := 0
			got, err := reader.VerifyAdmittedJobLaunch(t.Context(), query, []byte(event), func(raw json.RawMessage) error {
				verified++
				if string(raw) != responses[2].body || requests.Load() != 3 {
					t.Fatal("launch verifier must receive the one persisted Pod before the closing identity reads")
				}
				return nil
			})
			wantOwner := OwnerReference{APIVersion: "batch/v1", Kind: "Job", Name: query.JobName, UID: jobProvenanceUID, Controller: true}
			if err != nil || requests.Load() != 5 || credentials.Load() != 1 || verified != 1 || got.Controller != wantOwner ||
				got.Pod.Name != query.Name || got.Pod.UID != query.UID || got.Pod.Phase != test.phase ||
				got.Pod.Ready != "" || got.Pod.ResourceVersion != query.ResourceVersion || got.Pod.NodeName != "node-a" ||
				got.NamespaceUID != "namespace-a" || got.ServiceAccountUID != query.ServiceAccountUID || got.AuditID != admittedTestAuditID ||
				got.CompletedAt.IsZero() || !podShapeDigest.MatchString(got.TemplateDigest) || !strings.Contains(event, got.TemplateDigest) {
				t.Fatalf("admitted Job Pod = %#v, requests=%d credentials=%d verified=%d err=%v", got, requests.Load(), credentials.Load(), verified, err)
			}
		})
	}
}

func TestVerifyAdmittedJobLaunchRejectsWrongCreatorAndUnscopedBirth(t *testing.T) {
	for _, test := range []struct{ name, old, replacement string }{
		{"wrong username", jobProvenanceCreator, "system:serviceaccount:kube-system:replicaset-controller"},
		{"wrong authenticated UID", jobProvenanceCreatorUID, "another-controller-uid"},
		{"missing pinned UID", fmt.Sprintf(`"uid":%q,`, jobProvenanceCreatorUID), ""},
		{"duplicate UID", `"user":{`, `"user":{"uid":"another-controller-uid",`},
		{"impersonation", `"user":`, fmt.Sprintf(`"impersonatedUser":{"username":%q},"user":`, jobProvenanceCreator)},
		{"missing scoped evidence", podshape.AuditAnnotationKeyForPod(admittedTestUID), podshape.AuditAnnotationKeyForPod(jobProvenanceOtherUID)},
		{"dry run", "fieldManager=", "dryRun=All&fieldManager="},
		{"wrong webhook", "validate.launcher.iori.example", "foreign.launcher.iori.example"},
	} {
		t.Run(test.name, func(t *testing.T) {
			query, _, event := admittedJobPodFixture(t)
			changed := strings.ReplaceAll(event, test.old, test.replacement)
			if changed == event {
				t.Fatalf("fixture does not contain %q", test.old)
			}
			reader, requests := provenanceReaderFixture(t, nil, nil)
			got, err := reader.VerifyAdmittedJobLaunch(t.Context(), query, []byte(changed), func(json.RawMessage) error {
				t.Fatal("invalid audit event reached approved launch verification")
				return nil
			})
			if !errors.Is(err, ErrInvalidPodCreateAudit) || requests.Load() != 0 || got.AuditID != "" || got.Controller.UID != "" {
				t.Fatalf("invalid evidence was selected: %#v, requests=%d, error=%v", got, requests.Load(), err)
			}
		})
	}
}

func TestVerifyAdmittedJobLaunchRejectsIneligibleOrChangedLivePod(t *testing.T) {
	for _, test := range []struct {
		name, old, replacement string
		status                 int
		want                   error
	}{
		{name: "wrong owner version", old: `"batch/v1"`, replacement: `"batch/v1beta1"`, want: ErrPodProvenanceMismatch},
		{name: "wrong owner kind", old: `"kind":"Job"`, replacement: `"kind":"ReplicaSet"`, want: ErrPodProvenanceMismatch},
		{name: "wrong deterministic Job name", old: jobProvenanceName, replacement: "iori-job-" + strings.Repeat("a", 52), want: ErrPodProvenanceMismatch},
		{name: "noncontrolling Job owner", old: `"controller":true`, replacement: `"controller":false`, want: ErrPodProvenanceMismatch},
		{name: "malformed native Job UID", old: jobProvenanceUID, replacement: "invalid-job-uid", want: ErrPodProvenanceMismatch},
		{name: "Job UID equals Pod UID", old: jobProvenanceUID, replacement: admittedTestUID, want: ErrPodProvenanceMismatch},
		{name: "new Job UID with old birth digest", old: jobProvenanceUID, replacement: jobProvenanceOtherUID, want: ErrPodShapeMismatch},
		{name: "new Pod UID", old: admittedTestUID, replacement: jobProvenanceOtherUID, want: ErrPodProvenanceMismatch},
		{name: "changed Pod resource version", old: `"resourceVersion":"40"`, replacement: `"resourceVersion":"41"`, want: ErrPodProvenanceMismatch},
		{name: "changed ServiceAccount", old: `"serviceAccountName":"app-a"`, replacement: `"serviceAccountName":"app-b"`, want: ErrPodProvenanceMismatch},
		{name: "changed scope", old: `"worker"`, replacement: `"other"`, want: ErrPodProvenanceMismatch},
		{name: "tracking finalizer removed while active", old: jobTrackingMetadata, replacement: "", want: ErrPodShapeMismatch},
		{name: "multiple controllers", old: `"ownerReferences":[`, replacement: `"ownerReferences":[{"apiVersion":"apps/v1","kind":"ReplicaSet","name":"other","uid":"other-owner","controller":true},`, want: ErrInvalidResponse},
		{name: "terminating Pod", old: `"deletionTimestamp":null`, replacement: `"deletionTimestamp":"2026-12-05T10:30:00Z"`, want: ErrPodProvenanceMismatch},
		{name: "succeeded Pod", old: `"Pending"`, replacement: `"Succeeded"`, want: ErrPodProvenanceMismatch},
		{name: "failed Pod", old: `"Pending"`, replacement: `"Failed"`, want: ErrPodProvenanceMismatch},
		{name: "unknown Pod", old: `"Pending"`, replacement: `"Unknown"`, want: ErrPodProvenanceMismatch},
		{name: "missing Pod phase", old: `"phase":"Pending",`, replacement: "", want: ErrPodProvenanceMismatch},
		{name: "absent Pod", status: http.StatusNotFound, want: ErrUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			query, responses, event := admittedJobPodFixture(t)
			if test.old != "" {
				mutateJobFixture(t, &responses[2].body, test.old, test.replacement)
			}
			responses[2].status = test.status
			reader, requests := provenanceReaderFixture(t, responses[:3], nil)
			got, err := reader.VerifyAdmittedJobLaunch(t.Context(), query, []byte(event), func(json.RawMessage) error {
				t.Fatal("unproven Job Pod reached approved launch verification")
				return nil
			})
			if !errors.Is(err, test.want) || requests.Load() != 3 || got.AuditID != "" || got.Controller.UID != "" {
				t.Fatalf("unexpected admitted Job Pod: %#v, requests=%d, error=%v", got, requests.Load(), err)
			}
		})
	}
}

func TestVerifyAdmittedJobLaunchChecksLaunchAndClosingIdentity(t *testing.T) {
	for _, test := range []struct {
		name, old, replacement string
		index                  int
		want                   error
	}{
		{name: "approved render rejects bound bytes", index: 2, want: ErrPodShapeMismatch},
		{name: "ServiceAccount replaced after Pod read", index: 3, old: "sa-a", replacement: "new-sa", want: ErrPodProvenanceMismatch},
		{name: "Namespace replaced after Pod read", index: 4, old: "namespace-a", replacement: "new-namespace", want: ErrPodProvenanceMismatch},
	} {
		t.Run(test.name, func(t *testing.T) {
			query, responses, event := admittedJobPodFixture(t)
			if test.old != "" {
				mutateJobFixture(t, &responses[test.index].body, test.old, test.replacement)
			}
			reader, requests := provenanceReaderFixture(t, responses[:test.index+1], nil)
			verified := false
			got, err := reader.VerifyAdmittedJobLaunch(t.Context(), query, []byte(event), func(raw json.RawMessage) error {
				verified = true
				if string(raw) != responses[2].body {
					t.Fatal("launch was not bound to the persisted Pod")
				}
				if test.index == 2 {
					return errors.New("unapproved launch")
				}
				return nil
			})
			if !verified || !errors.Is(err, test.want) || int(requests.Load()) != test.index+1 || got.AuditID != "" || got.Controller.UID != "" {
				t.Fatalf("unexpected admitted Job Pod: %#v, requests=%d, verified=%v, error=%v", got, requests.Load(), verified, err)
			}
		})
	}
}

func TestVerifyAdmittedJobLaunchRequiresJobReaderAndPinnedQuery(t *testing.T) {
	q, _, event := admittedJobPodFixture(t)
	verify := func(json.RawMessage) error {
		t.Fatal("invalid query reached the verifier")
		return nil
	}
	for _, change := range []func(*JobPodProvenanceQuery){
		func(q *JobPodProvenanceQuery) { q.JobName = "other" },
		func(q *JobPodProvenanceQuery) { q.UID = "not-a-uid" },
		func(q *JobPodProvenanceQuery) { q.Creator = "system:anonymous" },
		func(q *JobPodProvenanceQuery) { q.CreatorUID = "not canonical" },
	} {
		query := q
		change(&query)
		reader, calls := provenanceReaderFixture(t, nil, nil)
		if _, err := reader.VerifyAdmittedJobLaunch(t.Context(), query, []byte(event), verify); !errors.Is(err, ErrInvalidPodProvenanceQuery) || calls.Load() != 0 {
			t.Fatalf("invalid query was not denied: %+v, requests=%d, error=%v", query, calls.Load(), err)
		}
	}
	reader, calls := provenanceReaderFixture(t, nil, func(cfg *PodProvenanceConfig) {
		cfg.Deployment = &DeploymentProvenancePin{Name: "deployment-a", UID: "deployment-uid", ServiceAccountName: "app-a", ServiceAccountUID: "sa-a"}
	})
	if _, err := reader.VerifyAdmittedJobLaunch(t.Context(), q, []byte(event), verify); !errors.Is(err, ErrInvalidPodProvenanceQuery) || calls.Load() != 0 {
		t.Fatalf("Deployment reader checked a Job: requests=%d, error=%v", calls.Load(), err)
	}
}

func TestVerifyAdmittedTerminalJobLaunchPinsPhaseAndLineage(t *testing.T) {
	for _, test := range []struct {
		name  string
		phase PodPhase
		edit  func(*testing.T, *TerminalJobPodProvenanceQuery, *string)
		want  error
	}{
		{name: "succeeded", phase: PodSucceeded},
		{name: "failed", phase: PodFailed},
		{name: "pending", phase: PodPending, want: ErrPodProvenanceMismatch},
		{name: "running", phase: PodRunning, want: ErrPodProvenanceMismatch},
		{name: "unknown", phase: PodUnknown, want: ErrPodProvenanceMismatch},
		{name: "other Job with the same name", phase: PodFailed, want: ErrPodProvenanceMismatch,
			edit: func(_ *testing.T, q *TerminalJobPodProvenanceQuery, _ *string) { q.JobUID = jobProvenanceOtherUID }},
		{name: "other Pod version", phase: PodSucceeded, want: ErrPodProvenanceMismatch,
			edit: func(_ *testing.T, q *TerminalJobPodProvenanceQuery, _ *string) { q.ResourceVersion = "41" }},
		{name: "missing Pod version", phase: PodFailed, want: ErrInvalidPodProvenanceQuery,
			edit: func(_ *testing.T, q *TerminalJobPodProvenanceQuery, _ *string) { q.ResourceVersion = "" }},
		{name: "missing creator UID pin", phase: PodFailed, want: ErrInvalidPodProvenanceQuery,
			edit: func(_ *testing.T, q *TerminalJobPodProvenanceQuery, _ *string) { q.CreatorUID = "" }},
		{name: "different authenticated creator UID", phase: PodSucceeded, want: ErrInvalidPodCreateAudit,
			edit: func(_ *testing.T, q *TerminalJobPodProvenanceQuery, _ *string) {
				q.CreatorUID = "different-controller-uid"
			}},
		{name: "unscoped birth", phase: PodFailed, want: ErrInvalidPodCreateAudit,
			edit: func(t *testing.T, q *TerminalJobPodProvenanceQuery, event *string) {
				mutateJobFixture(t, event, podshape.AuditAnnotationKeyForPod(string(q.UID)), podshape.AuditAnnotationKeyForPod(jobProvenanceOtherUID))
			}},
		{name: "null scoped digest", phase: PodFailed, want: ErrInvalidPodCreateAudit,
			edit: func(t *testing.T, q *TerminalJobPodProvenanceQuery, event *string) {
				var metadata struct{ Annotations map[string]string }
				if err := json.Unmarshal([]byte(*event), &metadata); err != nil {
					t.Fatal(err)
				}
				key := q.WebhookName + "/" + podshape.AuditAnnotationKeyForPod(string(q.UID))
				mutateJobFixture(t, event, fmt.Sprintf("%q:%q", key, metadata.Annotations[key]), fmt.Sprintf("%q:null", key))
			}},
	} {
		t.Run(test.name, func(t *testing.T) {
			live, responses, event := admittedJobPodFixture(t)
			query := TerminalJobPodProvenanceQuery{JobPodProvenanceQuery: live, JobUID: jobProvenanceUID}
			mutateJobFixture(t, &responses[2].body, jobTrackingMetadata, "")
			if test.phase != PodPending {
				mutateJobFixture(t, &responses[2].body, `"phase":"Pending"`, fmt.Sprintf(`"phase":%q`, test.phase))
			}
			if test.edit != nil {
				test.edit(t, &query, &event)
			}
			reader, requests := provenanceReaderFixture(t, responses, nil)
			verified := 0
			got, err := reader.VerifyAdmittedTerminalJobLaunch(t.Context(), query, []byte(event), func(raw json.RawMessage) error {
				verified++
				if string(raw) != responses[2].body || requests.Load() != 3 {
					t.Error("the verifier did not receive the Pod from the middle of the identity bracket")
				}
				return nil
			})
			if !errors.Is(err, test.want) {
				t.Fatalf("terminal Pod error = %v, want %v", err, test.want)
			}
			switch test.want {
			case nil:
				if verified != 1 || requests.Load() != 5 || got.Pod.Phase != test.phase || got.Pod.UID != query.UID ||
					got.Pod.ResourceVersion != query.ResourceVersion || got.Controller.UID != query.JobUID || got.AuditID != admittedTestAuditID ||
					!podShapeDigest.MatchString(got.TemplateDigest) || !strings.Contains(event, got.TemplateDigest) {
					t.Fatalf("terminal proof = %#v, verification calls=%d API requests=%d", got, verified, requests.Load())
				}
			case ErrInvalidPodCreateAudit, ErrInvalidPodProvenanceQuery:
				if verified != 0 || requests.Load() != 0 || got.AuditID != "" {
					t.Fatalf("invalid evidence reached Kubernetes: proof=%#v verifier=%d API=%d", got, verified, requests.Load())
				}
			default:
				if verified != 0 || requests.Load() != 3 || got.AuditID != "" {
					t.Fatalf("mismatched Pod reached launch verification: proof=%#v verifier=%d API=%d", got, verified, requests.Load())
				}
			}
		})
	}
}

func TestVerifyAdmittedTerminalJobLaunchRejectsTheWrongTrackingHistory(t *testing.T) {
	for _, test := range []struct {
		name, persisted string
		untrackedCreate bool
	}{
		{name: "CREATE without the tracker", untrackedCreate: true},
		{name: "tracker remains on terminal Pod", persisted: jobTrackingMetadata},
		{name: "unrelated metadata changed", persisted: `"annotations":{"other.example/key":"changed"},`},
	} {
		t.Run(test.name, func(t *testing.T) {
			live, responses, event := admittedJobPodFixture(t)
			query := TerminalJobPodProvenanceQuery{JobPodProvenanceQuery: live, JobUID: jobProvenanceUID}
			if test.untrackedCreate {
				bound := responses[2].body
				mutateJobFixture(t, &bound, jobTrackingMetadata, "")
				untracked, err := admittedJobCreateDigest(bound)
				if err != nil {
					t.Fatal(err)
				}
				tracked, err := admittedJobCreateDigest(responses[2].body)
				if err != nil {
					t.Fatal(err)
				}
				mutateJobFixture(t, &event, tracked, untracked)
			}
			mutateJobFixture(t, &responses[2].body, `"phase":"Pending"`, `"phase":"Succeeded"`)
			mutateJobFixture(t, &responses[2].body, jobTrackingMetadata, test.persisted)
			reader, requests := provenanceReaderFixture(t, responses[:3], nil)
			got, err := reader.VerifyAdmittedTerminalJobLaunch(t.Context(), query, []byte(event), func(json.RawMessage) error {
				t.Fatal("invalid recovery reached launch verification")
				return nil
			})
			if !errors.Is(err, ErrPodShapeMismatch) || got.AuditID != "" || requests.Load() != 3 {
				t.Fatalf("terminal proof = %#v, API calls=%d, error=%v", got, requests.Load(), err)
			}
		})
	}
}

func TestVerifyRegisteredTerminalJobPodPinsPersistedIdentityAndCreateSeal(t *testing.T) {
	for _, test := range []struct {
		name  string
		edit  func(*RegisteredTerminalJobPodQuery)
		old   string
		value string
		calls int
		want  error
	}{
		{name: "registered terminal Pod", calls: 3},
		{name: "same Pod UID at another resource version", old: `"resourceVersion":"40"`, value: `"resourceVersion":"41"`, calls: 2, want: ErrPodProvenanceMismatch},
		{name: "same name and resource version with another UID", old: admittedTestUID, value: jobProvenanceOtherUID, calls: 2, want: ErrPodProvenanceMismatch},
		{name: "same Job name with another owner UID", old: jobProvenanceUID, value: jobProvenanceOtherUID, calls: 2, want: ErrPodProvenanceMismatch},
		{name: "another terminal phase", old: `"phase":"Succeeded"`, value: `"phase":"Failed"`, calls: 2, want: ErrPodProvenanceMismatch},
		{name: "another application ServiceAccount", old: `"serviceAccountName":"app-a"`, value: `"serviceAccountName":"app-b"`, calls: 2, want: ErrPodProvenanceMismatch},
		{name: "deleting Pod", old: `"deletionTimestamp":null`, value: `"deletionTimestamp":"2026-12-05T10:30:00Z"`, calls: 2, want: ErrPodProvenanceMismatch},
		{name: "Pod metadata changed after CREATE", old: `"metadata":{`, value: `"metadata":{"annotations":{"other.example/key":"changed"},`, calls: 2, want: ErrPodShapeMismatch},
		{name: "missing CREATE seal", edit: func(q *RegisteredTerminalJobPodQuery) { q.FinalCreateDigest = "" }, want: ErrInvalidPodProvenanceQuery},
		{name: "namespace replaced after Pod read", old: `"uid":"namespace-a"`, value: `"uid":"new-namespace"`, calls: 3, want: ErrPodProvenanceMismatch},
	} {
		t.Run(test.name, func(t *testing.T) {
			launch, responses, _ := admittedJobPodFixture(t)
			seal, err := admittedJobCreateDigest(responses[2].body)
			if err != nil {
				t.Fatal(err)
			}
			query := RegisteredTerminalJobPodQuery{
				JobName: launch.JobName, JobUID: jobProvenanceUID, PodName: launch.Name,
				PodUID: launch.UID, ResourceVersion: launch.ResourceVersion, ServiceAccountName: launch.ServiceAccountName,
				FinalCreateDigest: seal, Phase: PodSucceeded,
			}
			reads := []provenanceResponse{responses[0], responses[2], responses[4]}
			mutateJobFixture(t, &reads[1].body, jobTrackingMetadata, "")
			mutateJobFixture(t, &reads[1].body, `"phase":"Pending"`, `"phase":"Succeeded"`)
			if test.edit != nil {
				test.edit(&query)
			}
			if test.old != "" {
				mutateJobFixture(t, &reads[test.calls-1].body, test.old, test.value)
			}
			reader, requests := provenanceReaderFixture(t, reads[:test.calls], nil)
			if err := reader.VerifyRegisteredTerminalJobPod(t.Context(), query); !errors.Is(err, test.want) || int(requests.Load()) != test.calls {
				t.Fatalf("registration check returned %v after %d reads, want %v after %d reads", err, requests.Load(), test.want, test.calls)
			}
		})
	}
}

func TestVerifyRegisteredTerminalJobLaunchPinsServiceAccountAndFinalShape(t *testing.T) {
	for _, tc := range []struct {
		name  string
		index int
		edit  func(string) string
		count int
		want  error
	}{
		{name: "sealed terminal launch", count: 5},
		{name: "replacement ServiceAccount after Pod observation", index: 3, count: 4, want: ErrPodProvenanceMismatch,
			edit: func(body string) string {
				return strings.Replace(body, "50810390-d492-40a3-afed-bce8eb66bb17", jobProvenanceOtherUID, 1)
			}},
		{name: "same UID but pending", index: 2, count: 3, want: ErrPodProvenanceMismatch,
			edit: func(body string) string { return strings.Replace(body, `"phase":"Succeeded"`, `"phase":"Pending"`, 1) }},
		{name: "another Pod resource version", index: 2, count: 3, want: ErrPodProvenanceMismatch,
			edit: func(body string) string {
				return strings.Replace(body, `"resourceVersion":"40"`, `"resourceVersion":"41"`, 1)
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			launch, responses, _ := admittedJobPodFixture(t)
			seal, err := admittedJobCreateDigest(responses[2].body)
			if err != nil {
				t.Fatal(err)
			}
			const serviceAccountUID = "50810390-d492-40a3-afed-bce8eb66bb17"
			for _, index := range []int{1, 3} {
				responses[index].body = strings.Replace(responses[index].body, string(launch.ServiceAccountUID), serviceAccountUID, 1)
			}
			mutateJobFixture(t, &responses[2].body, jobTrackingMetadata, "")
			mutateJobFixture(t, &responses[2].body, `"phase":"Pending"`, `"phase":"Succeeded"`)
			if tc.edit != nil {
				responses[tc.index].body = tc.edit(responses[tc.index].body)
			}
			reader, calls := provenanceReaderFixture(t, responses[:tc.count], nil)
			query := PodProvenanceQuery{Name: launch.Name, UID: launch.UID, ResourceVersion: launch.ResourceVersion,
				ServiceAccountName: launch.ServiceAccountName, ServiceAccountUID: serviceAccountUID, FinalCreateDigest: seal,
				Owner: OwnerReference{APIVersion: "batch/v1", Kind: "Job", Name: launch.JobName, UID: jobProvenanceUID, Controller: true}}
			verified := false
			got, err := reader.VerifyRegisteredTerminalJobLaunch(t.Context(), query, func(json.RawMessage) error {
				verified = true
				return nil
			})
			if !errors.Is(err, tc.want) || int(calls.Load()) != tc.count {
				t.Fatalf("registered terminal launch returned %v after %d calls, want %v after %d", err, calls.Load(), tc.want, tc.count)
			}
			if err == nil && (!verified || got.Pod.UID != launch.UID || got.Pod.Phase != PodSucceeded ||
				got.ServiceAccountUID != serviceAccountUID || got.TemplateDigest != seal || got.Controller != query.Owner) {
				t.Fatal("registered terminal launch did not confirm the exact approved Pod")
			}
		})
	}
}

func admittedJobPodFixture(t *testing.T) (JobPodProvenanceQuery, []provenanceResponse, string) {
	t.Helper()
	base, responses, event := admittedPodFixture(t)
	query := JobPodProvenanceQuery{Name: base.Name, UID: base.UID, ResourceVersion: "40", ServiceAccountName: base.ServiceAccountName,
		ServiceAccountUID: base.ServiceAccountUID, JobName: jobProvenanceName, WebhookName: base.WebhookName,
		Creator: jobProvenanceCreator, CreatorUID: jobProvenanceCreatorUID}
	responses[2].body = strings.NewReplacer(`"apps/v1"`, `"batch/v1"`, `"ReplicaSet"`, `"Job"`,
		`"owner-a"`, fmt.Sprintf(`%q`, query.JobName), `"owner-uid"`, fmt.Sprintf(`%q`, jobProvenanceUID),
		`"metadata":{`, `"metadata":{`+jobTrackingMetadata,
		`"status":{}`, `"status":{"phase":"Pending","initContainerStatuses":[{"name":"iori-launch-init","ready":false,"restartCount":0,"state":{"running":{}}}]}`).Replace(responses[2].body)
	digest, err := admittedJobCreateDigest(responses[2].body)
	if err != nil {
		t.Fatal(err)
	}
	event = strings.ReplaceAll(event, "replicaset-controller", "job-controller")
	mutateJobFixture(t, &event, `"user":{`, fmt.Sprintf(`"user":{"uid":%q,`, query.CreatorUID))
	mutateJobFixture(t, &event, `"annotations":{`, fmt.Sprintf(`"annotations":{%q:%q,`,
		query.WebhookName+"/"+podshape.AuditAnnotationKeyForPod(string(query.UID)), digest))
	return query, responses, event
}

func admittedJobCreateDigest(bound string) (string, error) {
	return podshape.FinalCreate([]byte(strings.Replace(bound, `"nodeName":"node-a",`, "", 1)))
}

func mutateJobFixture(t *testing.T, input *string, old, replacement string) {
	t.Helper()
	if !strings.Contains(*input, old) {
		t.Fatalf("fixture does not contain %q", old)
	}
	*input = strings.Replace(*input, old, replacement, 1)
}

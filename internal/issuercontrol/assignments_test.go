// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package issuercontrol

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

const (
	assignmentTestInstallation = "iori-mvp"
	assignmentTestCluster      = "iori-kind"
	assignmentTestIssuerUID    = "a7abf8c8-1683-462b-9ae2-738a0d031907"
	assignmentTestOtherUID     = "a7abf8c8-1683-462b-9ae2-738a0d031908"
)

func assignmentTestIntent(t *testing.T, action AssignmentAction) AssignmentIntent {
	t.Helper()
	const account = "acc0123456789abcdefg"
	const environment = "ien-0123456789abcdefg"
	intent := AssignmentIntent{
		Ref: AssignmentRef{ID: "assignment-1"}, InstallationID: assignmentTestInstallation, ClusterID: assignmentTestCluster,
		Action: action, SpecDigest: "sha256:" + strings.Repeat("1", 64),
		Revision: kubeobserve.ManagedHTTPSRevision{Generation: 1, Revision: 4, TargetsDigest: "sha256:" + strings.Repeat("2", 64)},
		Target: kubeobserve.ManagedHTTPSTarget{
			Address: kubeobserve.RouteReferenceAddress{
				AccountID: account, ProjectID: "prj0123456789abcdefg", ApplicationID: "iap-0123456789abcdefg", EnvironmentID: environment,
			},
			ComponentID: "app", ServiceAccountUID: "a7abf8c8-1683-462b-9ae2-738a0d031905",
			Deployment: workloadfence.Object{
				ClusterID: assignmentTestCluster, Namespace: account, Name: environment,
				NamespaceUID: "a7abf8c8-1683-462b-9ae2-738a0d031904", UID: "a7abf8c8-1683-462b-9ae2-738a0d031906",
			},
			Port: 8080, ProbePath: "/ready", Selector: map[string]string{"iori.pro-robotech.io/environment-id": environment},
		},
	}
	if action == AssignmentRetire {
		intent.Retirement = &AssignmentRetirement{ID: "retirement-1", Epoch: 5, OldIssuerUID: assignmentTestIssuerUID}
	}
	confirmed, err := NewAssignmentIntent(intent)
	if err != nil {
		t.Fatal(err)
	}
	return confirmed
}

func TestAssignmentIntentBindsAcceptedStateAndRetirement(t *testing.T) {
	for _, tt := range []struct {
		name   string
		action AssignmentAction
		change func(*AssignmentIntent)
	}{
		{"other durable reference", AssignmentEnsure, func(i *AssignmentIntent) { i.Ref.ID = "assignment-2" }},
		{"other spec", AssignmentEnsure, func(i *AssignmentIntent) { i.SpecDigest = i.Revision.TargetsDigest }},
		{"other generation", AssignmentEnsure, func(i *AssignmentIntent) { i.Revision.Generation++ }},
		{"other revision", AssignmentEnsure, func(i *AssignmentIntent) { i.Revision.Revision++ }},
		{"other targets", AssignmentEnsure, func(i *AssignmentIntent) { i.Revision.TargetsDigest = i.SpecDigest }},
		{"other namespace UID", AssignmentEnsure, func(i *AssignmentIntent) { i.Target.Deployment.NamespaceUID = assignmentTestOtherUID }},
		{"other Deployment UID", AssignmentEnsure, func(i *AssignmentIntent) { i.Target.Deployment.UID = assignmentTestOtherUID }},
		{"other ServiceAccount UID", AssignmentEnsure, func(i *AssignmentIntent) { i.Target.ServiceAccountUID = assignmentTestOtherUID }},
		{"other project", AssignmentEnsure, func(i *AssignmentIntent) { i.Target.Address.ProjectID = "prj0123456789abcdefh" }},
		{"other readiness probe", AssignmentEnsure, func(i *AssignmentIntent) { i.Target.ProbePath = "/new-ready" }},
		{"other retirement", AssignmentRetire, func(i *AssignmentIntent) { i.Retirement.ID = "retirement-2" }},
		{"other retirement epoch", AssignmentRetire, func(i *AssignmentIntent) { i.Retirement.Epoch++ }},
		{"other old Issuer UID", AssignmentRetire, func(i *AssignmentIntent) { i.Retirement.OldIssuerUID = assignmentTestOtherUID }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			intent := assignmentTestIntent(t, tt.action)
			before := intent.Ref.Digest
			tt.change(&intent)
			if !errors.Is(intent.Validate(), ErrInvalidAssignment) {
				t.Fatal("matched another intent's digest")
			}
			if _, err := NewAssignmentIntent(intent); !errors.Is(err, ErrInvalidAssignment) {
				t.Fatal("constructor replaced an existing mismatched digest")
			}
			intent.Ref.Digest = ""
			current, err := NewAssignmentIntent(intent)
			if err != nil || current.Ref.Digest == before {
				t.Fatalf("distinct intent did not acquire a distinct digest: %v", err)
			}
		})
	}
}

func TestAssignmentIntentRejectsInvalidNativeFacts(t *testing.T) {
	for _, tt := range []struct {
		name   string
		action AssignmentAction
		change func(*AssignmentIntent)
	}{
		{"unknown action", AssignmentEnsure, func(i *AssignmentIntent) { i.Action = "delete" }},
		{"missing retirement decision", AssignmentRetire, func(i *AssignmentIntent) { i.Retirement = nil }},
		{"zero retirement epoch", AssignmentRetire, func(i *AssignmentIntent) { i.Retirement.Epoch = 0 }},
		{"missing old Issuer UID", AssignmentRetire, func(i *AssignmentIntent) { i.Retirement.OldIssuerUID = "" }},
		{"old Issuer UID equals Deployment UID", AssignmentRetire, func(i *AssignmentIntent) {
			i.Retirement.OldIssuerUID = i.Target.Deployment.UID
		}},
		{"retirement bundled with ensure", AssignmentRetire, func(i *AssignmentIntent) { i.Action = AssignmentEnsure }},
		{"unsafe revision", AssignmentEnsure, func(i *AssignmentIntent) { i.Revision.Revision = jwsv1.MaxSafeEpoch + 1 }},
		{"unknown cluster", AssignmentEnsure, func(i *AssignmentIntent) { i.Target.Deployment.ClusterID = "other" }},
		{"foreign namespace", AssignmentEnsure, func(i *AssignmentIntent) { i.Target.Deployment.Namespace = "other" }},
		{"foreign Deployment name", AssignmentEnsure, func(i *AssignmentIntent) { i.Target.Deployment.Name = "other" }},
		{"unsupported selector", AssignmentEnsure, func(i *AssignmentIntent) { i.Target.Selector["other"] = "labels" }},
		{"invalid probe path", AssignmentEnsure, func(i *AssignmentIntent) { i.Target.ProbePath = "//other" }},
		{"aliased UIDs", AssignmentEnsure, func(i *AssignmentIntent) { i.Target.ServiceAccountUID = kubeobserve.UID(i.Target.Deployment.UID) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			intent := assignmentTestIntent(t, tt.action)
			intent.Ref.Digest = ""
			tt.change(&intent)
			if _, err := NewAssignmentIntent(intent); !errors.Is(err, ErrInvalidAssignment) {
				t.Fatalf("invalid assignment was accepted: %v", err)
			}
		})
	}
}

func TestAssignmentBatchAndResultUseExactScope(t *testing.T) {
	intent := assignmentTestIntent(t, AssignmentEnsure)
	if err := ValidateAssignmentBatch(assignmentTestInstallation, assignmentTestCluster, []AssignmentIntent{intent}); err != nil {
		t.Fatal(err)
	}
	if err := ValidateAssignmentBatch(assignmentTestInstallation, assignmentTestCluster, []AssignmentIntent{}); err != nil {
		t.Fatal(err)
	}
	duplicate := assignmentTestIntent(t, AssignmentRetire)
	duplicate.Ref = AssignmentRef{ID: "assignment-2"}
	duplicate, err := NewAssignmentIntent(duplicate)
	if err != nil {
		t.Fatal(err)
	}
	for _, batch := range [][]AssignmentIntent{nil, {intent, intent}, {intent, duplicate}, make([]AssignmentIntent, AssignmentBatchLimit+1)} {
		if err := ValidateAssignmentBatch(assignmentTestInstallation, assignmentTestCluster, batch); !errors.Is(err, ErrInvalidAssignment) {
			t.Fatal("accepted a nil, duplicate, conflicting or oversized batch")
		}
	}
	if err := ValidateAssignmentBatch("other", assignmentTestCluster, []AssignmentIntent{intent}); !errors.Is(err, ErrInvalidAssignment) {
		t.Fatal("accepted a foreign installation's intent")
	}
	result := AssignmentResult{Ref: intent.Ref, Action: AssignmentEnsure, IssuerUID: assignmentTestIssuerUID}
	if err := result.ValidateFor(intent); err != nil {
		t.Fatal(err)
	}
	if err := result.ValidateFor(duplicate); !errors.Is(err, ErrInvalidAssignment) {
		t.Fatal("accepted a report on another intent")
	}
	result = AssignmentResult{Ref: duplicate.Ref, Action: AssignmentRetire, IssuerUID: assignmentTestOtherUID}
	if err := result.ValidateFor(duplicate); !errors.Is(err, ErrInvalidAssignment) {
		t.Fatal("accepted retirement of another Issuer UID")
	}
	result.IssuerUID = assignmentTestIssuerUID
	if err := result.ValidateFor(duplicate); err != nil {
		t.Fatal(err)
	}
}

func TestAssignmentPermitRequiresTheExactCurrentReferenceAndShortDeadline(t *testing.T) {
	now := time.Now().UTC()
	intent := assignmentTestIntent(t, AssignmentEnsure)
	permit := AssignmentPermit{Ref: intent.Ref, ValidUntil: now.Add(AssignmentPermitLifetime)}
	if err := permit.Validate(intent.Ref, now); err != nil {
		t.Fatal(err)
	}
	other := intent.Ref
	other.ID = "another-assignment"
	if err := permit.Validate(other, now); !errors.Is(err, ErrInvalidAssignment) {
		t.Fatal("accepted a permit for a different assignment")
	}
	for _, deadline := range []time.Time{now, now.Add(-time.Second), now.Add(AssignmentPermitLifetime + time.Nanosecond),
		now.Add(time.Second).In(time.FixedZone("other", 3600))} {
		permit.ValidUntil = deadline
		if err := permit.Validate(intent.Ref, now); !errors.Is(err, ErrInvalidAssignment) {
			t.Fatalf("accepted invalid, expired or overlong permit: %s", deadline)
		}
	}
}

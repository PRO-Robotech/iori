// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/scopedeffect"
	"github.com/PRO-Robotech/iori/internal/scopedprofile"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

func TestScopedProjectionOrdersFreshWitnessesAroundNativeACL(t *testing.T) {
	fixture, reader := scopedProjectionFixtureForTest(t)
	got, err := reader.read(t.Context(), workloadobservation.VerifiedObservationOpening{}, fixture.query,
		fixture.selection, fixture.approved.DirectDelivery.SubjectTokenAudience, fixture.expected)
	if err != nil || got == nil || got.Query != fixture.query || got.Expected != fixture.expected || got.Applied != fixture.expected {
		t.Fatalf("exact scoped projection unavailable: %v", err)
	}
	want := []string{"before-owner-IAM", "before-plan", "before-fence", "iam", "journal", "native", "journal",
		"after-plan", "iam", "after-fence", "after-owner-IAM", "journal"}
	if !slices.Equal(fixture.steps, want) {
		t.Fatalf("read order = %v, want %v", fixture.steps, want)
	}
	if len(fixture.requests) != 2 || fixture.requests[0].AttemptID == fixture.requests[1].AttemptID {
		t.Fatal("runtime binding checks did not run independently")
	}
	for _, request := range fixture.requests {
		if request.Scope != fixture.query.Scope || request.SubjectID != reader.slot.key.SubjectID ||
			request.ClientID != fixture.query.ClientID || len(request.Bindings) != 1 ||
			request.Bindings[0].Path != secondRulePath || request.Bindings[0].PhysicalVersion != "1" {
			t.Fatal("runtime authorization did not check the exact compiled workload binding")
		}
	}
}

func TestScopedProjectionDeniesOrClosesUncertainReadSpans(t *testing.T) {
	for _, tc := range []struct {
		name     string
		edit     func(*scopedProjectionFixture)
		wantErr  error
		wantLast string
	}{
		{"early owner denial", func(f *scopedProjectionFixture) { f.deny = ScopedWorkloadBeforeACL }, nil, "before-owner-IAM"},
		{"late owner denial", func(f *scopedProjectionFixture) { f.deny = ScopedWorkloadAfterACL }, nil, "after-owner-IAM"},
		{"lost late owner response", func(f *scopedProjectionFixture) { f.ownerUnavailable = ScopedWorkloadAfterACL }, ErrProjectionUnavailable, "after-owner-IAM"},
		{"independently absent Profile", func(f *scopedProjectionFixture) { f.profileMismatch = ScopedWorkloadAfterACL }, nil, "after-plan"},
		{"foreign Profile identity", func(f *scopedProjectionFixture) { f.foreignProfile = true }, ErrProjectionUnavailable, "before-plan"},
		{"reused early Plan and Profile", func(f *scopedProjectionFixture) { f.replayPlan = true }, ErrProjectionUnavailable, "after-plan"},
		{"changed Plan under same approved hints", func(f *scopedProjectionFixture) { f.mutateDuringACL = true }, nil, "after-plan"},
		{"native fence moves during closing binding IAM", func(f *scopedProjectionFixture) { f.moveDuringBindingIAM = true }, nil, "after-fence"},
		{"reused early physical fence", func(f *scopedProjectionFixture) { f.replayFence = true }, ErrProjectionUnavailable, "after-fence"},
		{"same native ACL at another applied revision", func(f *scopedProjectionFixture) { f.journal.revision.Number++ }, nil, "journal"},
		{"head advances during closing scoped IAM", func(f *scopedProjectionFixture) { f.replaceHeadLate = true }, ErrProjectionNotReady, "journal"},
		{"native ACL unavailable", func(f *scopedProjectionFixture) { f.native.policy = "invalid native policy" }, ErrProjectionNotReady, "native"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture, reader := scopedProjectionFixtureForTest(t)
			tc.edit(fixture)
			got, err := reader.read(t.Context(), workloadobservation.VerifiedObservationOpening{}, fixture.query,
				fixture.selection, fixture.approved.DirectDelivery.SubjectTokenAudience, fixture.expected)
			if got != nil || !errors.Is(err, tc.wantErr) || len(fixture.steps) == 0 || fixture.steps[len(fixture.steps)-1] != tc.wantLast {
				t.Fatalf("read returned %+v, %v after %v", got, err, fixture.steps)
			}
		})
	}
}

func TestScopedProjectionPublicEntryRequiresSignedOpeningAndWitnesses(t *testing.T) {
	fixture, reader := scopedProjectionFixtureForTest(t)
	if got, err := reader.Read(t.Context(), workloadobservation.VerifiedObservationOpening{}, 1, workloadgrant.VerifiedSignedMetadata{}); got != nil || !errors.Is(err, ErrProjectionUnavailable) || len(fixture.steps) != 0 {
		t.Fatal("public read contacted an owner for an unchecked opening")
	}
	pin := reader.slot.pin
	if got, err := NewScopedWorkloadReader(ScopedWorkloadConfig{Slot: pin, OwnerURI: reader.owner.Identity,
		Applied: reader.applied, Bindings: fixture, Witnesses: (*scopedProjectionFixture)(nil), Authority: fixture}); got != nil || !errors.Is(err, ErrProjectionUnavailable) {
		t.Fatal("scoped projection accepted an absent witness source")
	}
}

type scopedProjectionFixture struct {
	*workloadDeploymentFixture
	selection            scopedeffect.Selection
	expected             vaultgrant.AppliedProjection
	plan                 *ScopedWorkloadPlanWitness
	fence                *scopedeffect.Result
	installedAt          time.Time
	deny                 ScopedWorkloadPhase
	ownerUnavailable     ScopedWorkloadPhase
	profileMismatch      ScopedWorkloadPhase
	foreignProfile       bool
	replayPlan           bool
	replayFence          bool
	mutateDuringACL      bool
	moveDuringBindingIAM bool
	replaceHeadLate      bool
}

func scopedProjectionFixtureForTest(t *testing.T) (*scopedProjectionFixture, *ScopedWorkloadReader) {
	t.Helper()
	base := newWorkloadDeploymentFixture(t)
	pin := base.reader.slot.pin
	pin.ControllerID = "controller-a"
	key := workloadfence.Key{InstallationID: base.query.Scope.InstallationID, OwnerID: pin.OwnerID, TargetID: pin.TargetID, Address: pin.Address}
	selection, err := scopedeffect.SelectionFor(key, workloadobservation.ObservationTarget{
		Scope: base.approved.Scope, ClusterID: pin.ClusterID, ControllerID: pin.ControllerID, WorkloadTargetID: pin.TargetID,
	})
	if err != nil {
		t.Fatal(err)
	}
	fixture := &scopedProjectionFixture{workloadDeploymentFixture: base, selection: selection, installedAt: time.Now().Add(-time.Hour),
		expected: vaultgrant.AppliedProjection{Revision: "5", Digest: base.journal.revision.Digest}}
	fixture.native.afterRead = func() {
		fixture.steps = append(fixture.steps, "native")
		if fixture.mutateDuringACL {
			// Deliberately mutate the original plan slice after the first read.
			// This field is not part of the derived ACL rules.
			fixture.approved.Render[0].EnvName = "OTHER"
		}
	}
	reader, err := NewScopedWorkloadReader(ScopedWorkloadConfig{Slot: pin, OwnerURI: "spiffe://site.test/projection", Applied: base.reader.applied,
		Bindings: fixture, Witnesses: fixture, Authority: fixture})
	if err != nil {
		t.Fatal(err)
	}
	return fixture, reader
}

func (f *scopedProjectionFixture) ReadScopedWorkloadPlan(_ context.Context, phase ScopedWorkloadPhase,
	_ workloadobservation.VerifiedObservationOpening,
) (*ScopedWorkloadPlanWitness, error) {
	f.steps = append(f.steps, scopedPhaseName(phase)+"-plan")
	if phase == ScopedWorkloadAfterACL && f.replayPlan {
		return f.plan, nil
	}
	plan := f.approved
	plan.MeasuredAt, plan.ReadAt = f.installedAt, time.Now()
	identity := scopedprofile.Identity{ClusterID: f.selection.ClusterID, AccountID: f.selection.AccountID, ApplicationID: f.selection.ApplicationID,
		NamespaceUID: f.query.Scope.NamespaceUID, ServiceAccountUID: f.query.Scope.ServiceAccountUID}
	if f.foreignProfile {
		identity.ClusterID = "foreign"
	}
	f.plan = &ScopedWorkloadPlanWitness{Plan: plan, Profile: scopedprofile.Result{Identity: identity,
		MeasuredAt: time.Now(), Matches: phase != f.profileMismatch}}
	return f.plan, nil
}

func (f *scopedProjectionFixture) ReadScopedWorkloadFence(_ context.Context, phase ScopedWorkloadPhase,
	_ workloadobservation.VerifiedObservationOpening,
) (*scopedeffect.Result, error) {
	f.steps = append(f.steps, scopedPhaseName(phase)+"-fence")
	if phase == ScopedWorkloadAfterACL && f.replayFence {
		return f.fence, nil
	}
	now := time.Now()
	f.fence = &scopedeffect.Result{Selection: f.selection, State: workloadfence.Open, InventoryDigest: f.fenceDigest,
		SnapshotID: scopedPhaseName(phase) + "-native-fence", MeasuredAt: now, ReadAt: now, InstalledAt: f.installedAt}
	return f.fence, nil
}

func (f *scopedProjectionFixture) AuthorizeScopedWorkloadProjection(_ context.Context, phase ScopedWorkloadPhase,
	_ workloadobservation.VerifiedObservationOpening,
) (bool, error) {
	f.steps = append(f.steps, scopedPhaseName(phase)+"-owner-IAM")
	if phase == ScopedWorkloadAfterACL && f.replaceHeadLate {
		f.journal.revision.Number++
	}
	if phase == f.ownerUnavailable {
		return false, ErrProjectionUnavailable
	}
	return phase != f.deny, nil
}

func (f *scopedProjectionFixture) AuthorizeRuntimeBindings(ctx context.Context, request vaultgrant.RuntimeBindingRequest) (bool, error) {
	allowed, err := f.workloadProjectionFixture.AuthorizeRuntimeBindings(ctx, request)
	if len(f.requests) == 2 && f.moveDuringBindingIAM {
		f.fenceDigest = journalTestDigest("b")
	}
	return allowed, err
}

func scopedPhaseName(phase ScopedWorkloadPhase) string {
	if phase == ScopedWorkloadBeforeACL {
		return "before"
	}
	return "after"
}

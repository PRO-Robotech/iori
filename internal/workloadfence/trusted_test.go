// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfence

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestTrustedDeploymentDispatchPinsDurableImageAndNeverReplaysPatch(t *testing.T) {
	f, authority, physical := newTrustedDeploymentFixture(t)
	// The opening lease authorizes the transition into Open. A new image
	// outcome uses an independently renewed OCI decision even much later.
	f.journal.head.BarrierExpiresAt = time.Now().Add(-time.Second)
	physical.loseResponse = true
	physical.wrongReadback = true
	if _, err := f.owner.Execute(t.Context(), f.request); !errors.Is(err, ErrUnavailable) ||
		f.journal.head.Pending == nil || physical.workloadAttempts != 1 {
		t.Fatalf("a different live application image settled the command: %v, attempts=%d", err, physical.workloadAttempts)
	}
	if d := f.journal.head.Pending.TrustedImage; d == nil || d.Admission != authority.admission ||
		d.ComponentID != f.request.ComponentID || d.ChangeDigest != f.request.ChangeDigest || d.NativeImage != physical.image {
		t.Fatalf("durable image decision = %+v", d)
	}
	if physical.applyDeadline.IsZero() || physical.applyDeadline.After(authority.imageExpiry) ||
		authority.checks != 2 {
		t.Fatalf("dispatch missed its lease or fresh check: %v, checks=%d", physical.applyDeadline, authority.checks)
	}
	physical.wrongReadback = false
	authority.check = func(int) error { return ErrDenied }
	committed, err := f.owner.Execute(t.Context(), f.request)
	if err != nil || committed.State != Committed || physical.workloadAttempts != 1 || authority.checks != 2 ||
		committed.TrustedImage == nil || !sameJournalCommand(&committed, f.journal.commands[f.request.ID]) {
		t.Fatalf("protected replay resolved without dispatch: %s, %v, attempts=%d", committed.State, err, physical.workloadAttempts)
	}
	result, err := f.owner.ConfirmSlotSettlement(t.Context(), f.scope, f.edit)
	if err != nil || result != "applied" || authority.checks != 2 {
		t.Fatalf("independent route settlement consulted a new OCI decision: %q, %v", result, err)
	}

	authority.check = nil
	deactivate := f.deactivation(t)
	outcome, err := f.owner.Execute(t.Context(), deactivate)
	if err != nil || outcome.State != Committed || outcome.TrustedImage != nil ||
		outcome.Patch.BeforeTemplateDigest == "" || outcome.Patch.Workload.Replicas != 0 ||
		physical.replicas != 0 || authority.checks != 2 || physical.workloadAttempts != 2 {
		t.Fatalf("trusted scale-to-zero changed the template or required renewal: %s, %v", outcome.State, err)
	}
}

func TestTrustedDeploymentNeverDispatchesAfterReservationDenial(t *testing.T) {
	f, authority, physical := newTrustedDeploymentFixture(t)
	authority.check = func(n int) error {
		if n == 2 {
			return ErrDenied
		}
		return nil
	}
	if _, err := f.owner.Execute(t.Context(), f.request); !errors.Is(err, ErrDenied) ||
		f.journal.head.Pending == nil || physical.workloadAttempts != 0 {
		t.Fatalf("authority denial after WAL reservation: %v, attempts=%d", err, physical.workloadAttempts)
	}
	reserved := *f.journal.head.Pending
	if err := checkTrustedReservation(reserved.TrustedImage.ExpiresAt, *f.journal.head, reserved); !errors.Is(err, ErrStale) {
		t.Fatalf("database clock accepted an expired image decision: %v", err)
	}
	forged := *reserved.TrustedImage
	forged.NativeImage = forged.DeclaredImage
	reserved.TrustedImage = &forged
	if err := checkTrustedReservation(time.Now(), *f.journal.head, reserved); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("journal accepted an image different from the frozen patch: %v", err)
	}
	if _, err := f.owner.Execute(t.Context(), f.request); !errors.Is(err, ErrUnavailable) ||
		authority.checks != 2 || physical.workloadAttempts != 0 {
		t.Fatalf("reserved retry issued a protected dispatch: %v, attempts=%d, checks=%d", err, physical.workloadAttempts, authority.checks)
	}
}

func newTrustedDeploymentFixture(t *testing.T) (*routedWorkloadFixture, *trustedDeploymentAuthority, *trustedDeploymentBackend) {
	t.Helper()
	f := newRoutedWorkloadFixture(t)
	pair, controller := f.request.Pair, f.request.ControllerIdentity
	pair.Generation++
	request := f.request
	request.Pair = pair
	native := "registry.example/team/app@sha256:" + strings.Repeat("b", 64)
	declared := "registry.example/team/app@sha256:" + strings.Repeat("a", 64)
	change, digest, err := NormalizeChange(WorkloadChange{Replicas: 1,
		Template: json.RawMessage(`{"spec":{"containers":[{"name":"app","image":"` + native + `"}]}}`)})
	if err != nil {
		t.Fatal(err)
	}
	request.ChangeDigest = digest
	f.request, f.authority.change = request, change
	f.edit.Fence, f.edit.Change.ChangeDigest = routeFence(pair, controller), digest
	f.permitEdit = f.edit
	pin := "sha256:" + strings.Repeat("c", 64)
	admission := TrustedAdmission{Key: f.owner.key, Pair: pair, ControllerIdentity: controller, PolicyID: "builder",
		PolicyRevision: "p1", PolicyGeneration: 1, PolicyDigest: "sha256:" + strings.Repeat("d", 64),
		PlatformsDigest: "sha256:" + strings.Repeat("e", 64), ActivationDigest: pin}
	authority := &trustedDeploymentAuthority{testFenceAuthority: f.authority, admission: admission, declared: declared,
		barrierExpiry: time.Now().Add(time.Minute).Truncate(time.Second),
		imageExpiry:   time.Now().Add(time.Minute).UTC().Truncate(time.Microsecond)}
	physical := &trustedDeploymentBackend{routedTestBackend: f.backend}
	f.owner.authority, f.owner.backend = authority, physical
	f.prepare(t, pair, controller)
	f.install(t, pair, controller)
	installed := *f.journal.head
	if opened, err := f.owner.BeginOpen(t.Context(), installed.Sequence, controller, BarrierSubmission{ObservedAt: installed.InstalledAt}); err != nil ||
		opened.Fence == nil || opened.Fence.BaseAdmission != nil || opened.Fence.TrustedAdmission == nil ||
		*opened.Fence.TrustedAdmission != admission {
		t.Fatalf("trusted mixed opening = %+v, %v", opened, err)
	}
	if opened, err := f.owner.AdvanceGate(t.Context(), controller, pair); err != nil || opened.Fence.State != Open ||
		opened.Fence.BarrierDigest != pin || !opened.Fence.hasAdmission() {
		t.Fatalf("trusted native open = %+v, %v", opened, err)
	}
	return f, authority, physical
}

type trustedDeploymentAuthority struct {
	*testFenceAuthority
	admission     TrustedAdmission
	declared      string
	barrierExpiry time.Time
	imageExpiry   time.Time
	checks        int
	check         func(int) error
}

func (a *trustedDeploymentAuthority) AuthorizeWorkloadOpening(context.Context, Key, Pair, string) (OpeningAdmission, error) {
	return OpeningAdmission{Trusted: &a.admission}, nil
}

func (a *trustedDeploymentAuthority) VerifyTransitionOpening(_ context.Context, key Key, pair Pair, controller, activationDigest string,
	checkpoint TransitionOpeningCheckpoint, _ BarrierSubmission) (time.Time, error) {
	if key != a.admission.Key || pair != a.admission.Pair || controller != a.admission.ControllerIdentity ||
		activationDigest != a.admission.ActivationDigest || checkpoint.EvidenceRef == "" || checkpoint.ClosedAt.IsZero() {
		return time.Time{}, ErrDenied
	}
	return a.barrierExpiry, nil
}

func (a *trustedDeploymentAuthority) ConfirmTrustedAdmission(_ context.Context, admission TrustedAdmission) error {
	if admission != a.admission {
		return ErrStale
	}
	return nil
}

func (a *trustedDeploymentAuthority) AuthorizeTrustedDispatch(_ context.Context, admission TrustedAdmission, request WorkRequest,
	change WorkloadChange) (*TrustedImageDecision, error) {
	if change.Retire || change.Deactivate {
		return nil, nil
	}
	a.checks++
	if a.check != nil {
		if err := a.check(a.checks); err != nil {
			return nil, err
		}
	}
	native, err := change.NativeApplicationImage()
	if err != nil {
		return nil, err
	}
	return &TrustedImageDecision{Admission: admission, ComponentID: request.ComponentID, ChangeDigest: request.ChangeDigest,
		DeclaredImage: a.declared, NativeImage: native, ExpiresAt: a.imageExpiry}, nil
}

type trustedDeploymentBackend struct {
	*routedTestBackend
	image         string
	wrongReadback bool
	applyDeadline time.Time
}

func (b *trustedDeploymentBackend) Apply(ctx context.Context, patch Patch) error {
	err := b.routedTestBackend.Apply(ctx, patch)
	if patch.Workload != nil && !patch.Workload.Retire && !patch.Workload.Deactivate && b.state.Command == patch.Command {
		b.image, _ = patch.Workload.NativeApplicationImage()
		b.applyDeadline, _ = ctx.Deadline()
	}
	return err
}

func (b *trustedDeploymentBackend) ReadApplicationImage(context.Context) (ObjectState, string, error) {
	if b.wrongReadback {
		return b.state, "unexpected-image", nil
	}
	return b.state, b.image, nil
}

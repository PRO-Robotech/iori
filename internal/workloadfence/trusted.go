// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfence

import (
	"context"
	"encoding/json"
	"time"

	"github.com/PRO-Robotech/iori/internal/spec"
)

// TrustedAdmission pins the qualified policy for the exact gate. The opening
// barrier's expiry governs the transition into Open; image decisions govern
// individual protected template writes.
type TrustedAdmission struct {
	Key                Key
	Pair               Pair
	ControllerIdentity string
	PolicyID           string
	PolicyRevision     string
	PolicyDigest       string
	PolicyGeneration   int64
	PlatformsDigest    string
	ActivationDigest   string `json:",omitempty"`
}

func (a *TrustedAdmission) matches(fence Fence) bool {
	return a != nil && a.Key == fence.Key && a.Pair == fence.Pair && a.ControllerIdentity == fence.ControllerIdentity &&
		identityPattern.MatchString(a.PolicyID) && identityPattern.MatchString(a.PolicyRevision) &&
		digestPattern.MatchString(a.PolicyDigest) && a.PolicyGeneration > 0 && digestPattern.MatchString(a.PlatformsDigest) &&
		(a.ActivationDigest == "" || (digestPattern.MatchString(a.ActivationDigest) && a.ActivationDigest == fence.BarrierDigest))
}

func sameTrustedAdmission(a, b *TrustedAdmission) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// OpeningAdmission is the policy profile selected by the authenticated target.
type OpeningAdmission struct {
	Base    *BaseAdmission
	Trusted *TrustedAdmission
}

// TrustedImageDecision records the exact declared and rendered image approved
// for a single frozen command. Proof freshness is checked before reservation
// and before dispatch. Cleanup does not need an image decision.
type TrustedImageDecision struct {
	Admission     TrustedAdmission
	ComponentID   string
	ChangeDigest  string
	DeclaredImage string
	NativeImage   string
	ExpiresAt     time.Time
}

func (d *TrustedImageDecision) matches(fence Fence, command Command) bool {
	if d == nil || fence.TrustedAdmission == nil || d.Admission != *fence.TrustedAdmission ||
		d.ComponentID != command.ComponentID || !identityPattern.MatchString(d.ComponentID) ||
		d.ChangeDigest != command.ChangeDigest || d.ExpiresAt.Unix() <= 0 || command.Patch.Workload == nil {
		return false
	}
	_, digest, err := NormalizeChange(*command.Patch.Workload)
	if err != nil || digest != d.ChangeDigest {
		return false
	}
	native, err := command.Patch.Workload.NativeApplicationImage()
	if err != nil || native != d.NativeImage {
		return false
	}
	declared, err := spec.ParseImage(d.DeclaredImage)
	if err != nil {
		return false
	}
	image, err := spec.ParseImage(native)
	return err == nil && image.Registry == declared.Registry && image.Repository == declared.Repository
}

// checkTrustedReservation runs inside the journal lock and uses the database
// clock. Outcomes and closure can settle after expiry without dispatch.
func checkTrustedReservation(now time.Time, fence Fence, command Command) error {
	if fence.TrustedAdmission == nil {
		if command.TrustedImage != nil {
			return ErrInvalid
		}
		return nil
	}
	change := command.Patch.Workload
	if change == nil {
		return ErrInvalid
	}
	if change.Retire || change.Deactivate {
		_, digest, err := NormalizeChange(*change)
		if err != nil || digest != command.ChangeDigest || command.TrustedImage != nil ||
			!digestPattern.MatchString(command.Patch.BeforeTemplateDigest) {
			return ErrInvalid
		}
		return nil
	}
	if !command.TrustedImage.matches(fence, command) {
		return ErrUnavailable
	}
	if !now.Before(command.TrustedImage.ExpiresAt) {
		return ErrStale
	}
	return nil
}

func sameTrustedImageBinding(a, b *TrustedImageDecision) bool {
	if a == nil || b == nil {
		return a == b
	}
	left, right := *a, *b
	left.ExpiresAt, right.ExpiresAt = time.Time{}, time.Time{}
	return left == right
}

// ApplicationImageReader reads the current native template and markers from
// the same pinned Deployment.
type ApplicationImageReader interface {
	ReadApplicationImage(context.Context) (ObjectState, string, error)
}

// TrustedAuthority reads current policy and checks positive template writes
// against the installed OCI attestation authority.
type TrustedAuthority interface {
	AuthorizeWorkloadOpening(ctx context.Context, key Key, pair Pair, controller string) (OpeningAdmission, error)
	ConfirmTrustedAdmission(context.Context, TrustedAdmission) error
	AuthorizeTrustedDispatch(context.Context, TrustedAdmission, WorkRequest, WorkloadChange) (*TrustedImageDecision, error)
}

func (f Fence) hasAdmission() bool {
	if f.BaseAdmission != nil {
		return f.TrustedAdmission == nil && f.BaseAdmission.matches(f)
	}
	return f.TrustedAdmission.matches(f)
}

func sameAdmission(a, b Fence) bool {
	return sameBaseAdmission(a.BaseAdmission, b.BaseAdmission) && sameTrustedAdmission(a.TrustedAdmission, b.TrustedAdmission)
}

func (o *Owner) verifyOpenAdmission(ctx context.Context, fence Fence) error {
	if !fence.hasAdmission() {
		return ErrUnavailable
	}
	if fence.TrustedAdmission == nil {
		return o.verifyBaseAdmission(ctx, fence)
	}
	authority, ok := o.authority.(TrustedAuthority)
	if !ok {
		return ErrUnavailable
	}
	return authority.ConfirmTrustedAdmission(ctx, *fence.TrustedAdmission)
}

func (o *Owner) authorizeDispatch(ctx context.Context, fence Fence, request WorkRequest, command Command) (*TrustedImageDecision, error) {
	if fence.TrustedAdmission == nil {
		return nil, o.verifyBaseAdmission(ctx, fence)
	}
	if !fence.hasAdmission() || command.Patch.Workload == nil {
		return nil, ErrUnavailable
	}
	authority, ok := o.authority.(TrustedAuthority)
	if !ok {
		return nil, ErrUnavailable
	}
	decision, err := authority.AuthorizeTrustedDispatch(ctx, *fence.TrustedAdmission, request, *command.Patch.Workload)
	if err != nil {
		return nil, err
	}
	if request.Retire || request.Deactivate {
		if decision != nil || !digestPattern.MatchString(command.Patch.BeforeTemplateDigest) {
			return nil, ErrUnavailable
		}
		return nil, nil
	}
	if _, ok := o.backend.(ApplicationImageReader); !ok {
		return nil, ErrUnavailable
	}
	if !decision.matches(fence, command) || !time.Now().Before(decision.ExpiresAt) {
		return nil, ErrUnavailable
	}
	snapshot := *decision
	return &snapshot, nil
}

// NativeApplicationImage identifies the actual platform manifest in the exact
// frozen Deployment template. The installed renderer supplies one application
// container, separately from the installed launch and delivery init containers.
func (c WorkloadChange) NativeApplicationImage() (string, error) {
	var template struct {
		Spec struct {
			Containers []struct {
				Name  string `json:"name"`
				Image string `json:"image"`
			} `json:"containers"`
		} `json:"spec"`
	}
	if c.Retire || c.Deactivate || len(c.Template) > maxTemplate ||
		json.Unmarshal(c.Template, &template) != nil || len(template.Spec.Containers) != 1 ||
		template.Spec.Containers[0].Name != "app" {
		return "", ErrDenied
	}
	reference := template.Spec.Containers[0].Image
	if _, err := spec.ParseImage(reference); err != nil {
		return "", ErrDenied
	}
	return reference, nil
}

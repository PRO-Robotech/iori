// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controllertarget

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/registry"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/trustedimage"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestTrustedWorkloadAuthorityBindsFreshPolicyAndNativeImage(t *testing.T) {
	job, target, gate, _, _ := jobAuthorityFixture(t)
	source := job.Targets.(*targetFixture)
	key := workloadfence.Key{InstallationID: gate.Scope.InstallationID, OwnerID: "workload-owner",
		TargetID: "pods", Address: gate.Scope.Address}
	pair := workloadfence.Pair{Generation: gate.Pair.Generation, Revision: gate.Pair.Revision, TargetsDigest: gate.Pair.TargetsDigest}
	policy := &ioriv1.TrustedBuildState{Mode: "trusted", PolicyId: "builder", PolicyRevision: "p1", Generation: 3,
		PolicyDigest: "sha256:" + strings.Repeat("d", 64), RequiredPlatforms: []string{"linux/amd64"},
		AssignmentGeneration: pair.Generation, TransitionOpen: proto.Bool(false)}
	target.TrustedBuildState = policy
	const component = "worker"
	declared, err := trustedWorkloadComponent(target.GetCurrent(), component)
	if err != nil {
		t.Fatal(err)
	}
	requested, err := spec.ParseImage(declared.GetImage())
	if err != nil {
		t.Fatal(err)
	}
	manifest := "sha256:" + strings.Repeat("b", 64)
	native := requested.Registry + "/" + requested.Repository + "@" + manifest
	expiry := time.Now().Add(time.Minute).UTC().Truncate(time.Microsecond)
	change, digest, err := workloadfence.NormalizeChange(workloadfence.WorkloadChange{Replicas: 1,
		Template: json.RawMessage(`{"spec":{"containers":[{"name":"app","image":"` + native + `"}]}}`)})
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	alter := func(*registry.ManifestEvidence) {}
	var afterVerification func()
	proofs := trustedWorkloadRegistry(func(_ context.Context, got store.Environment, app *ioriv1.ApplicationSpec) (
		string, time.Time, []registry.ManifestEvidence, error) {
		calls++
		if got.Address != key.Address || got.TrustedBuildGeneration != policy.GetGeneration() ||
			len(app.GetComponents()) != 1 || !proto.Equal(app.GetComponents()[0], declared) {
			t.Fatalf("registry request escaped active declaration: %+v, %+v", got, app)
		}
		decision := registry.ManifestEvidence{ComponentID: component, ImageReference: declared.GetImage(),
			Platforms: []registry.PlatformEvidence{{OS: "linux", Architecture: "amd64", ManifestDigest: manifest}},
			TrustedBuild: &registry.TrustedBuildEvidence{Policy: registry.TrustedBuildPolicy(got.TrustedBuild),
				PolicyDigest: policy.GetPolicyDigest(), SubjectDigest: requested.Digest, AttestationDigest: jobAuthorityDigest, UsableUntil: expiry},
		}
		alter(&decision)
		if afterVerification != nil {
			afterVerification()
		}
		return "", expiry, []registry.ManifestEvidence{decision}, nil
	})
	authority := &Authority{cfg: AuthorityConfig{Key: key, ControllerID: gate.ControllerID,
		ComponentID: component, Targets: source, TrustedImages: trustedimage.New(proofs)}}
	open, err := authority.AuthorizeWorkloadOpening(t.Context(), key, pair, gate.ControllerID)
	if err != nil || open.Base != nil || open.Trusted == nil || open.Trusted.PolicyDigest != policy.GetPolicyDigest() || calls != 0 {
		t.Fatalf("trusted ordinary opening selection = %+v, %v", open, err)
	}
	request := workloadfence.WorkRequest{ID: "issue", Pair: pair, ControllerIdentity: gate.ControllerID,
		ComponentID: component, ChangeDigest: digest}
	check := func() (*workloadfence.TrustedImageDecision, error) {
		return authority.AuthorizeTrustedDispatch(t.Context(), *open.Trusted, request, change)
	}
	got, err := check()
	if err != nil || got == nil || got.NativeImage != native || got.DeclaredImage != declared.GetImage() ||
		!got.ExpiresAt.Equal(expiry) || got.ChangeDigest != digest || calls != 1 {
		t.Fatalf("trusted dispatch decision = %+v, %v", got, err)
	}

	alter = func(decision *registry.ManifestEvidence) { decision.Platforms[0].ManifestDigest = requested.Digest }
	if got, err := check(); got != nil || !errors.Is(err, workloadfence.ErrDenied) {
		t.Fatalf("approval for another child manifest was accepted: %+v %v", got, err)
	}
	alter = func(decision *registry.ManifestEvidence) { decision.TrustedBuild.PolicyDigest = jobAuthorityDigest }
	if got, err := check(); got != nil || !errors.Is(err, workloadfence.ErrUnavailable) {
		t.Fatalf("approval from another policy digest was accepted: %+v %v", got, err)
	}
	alter = func(*registry.ManifestEvidence) {}
	afterVerification = func() {
		replacement := proto.CloneOf(target)
		replacement.TrustedBuildState.Generation++
		source.reply = replacement
	}
	if got, err := check(); got != nil || !errors.Is(err, workloadfence.ErrStale) {
		t.Fatalf("policy switch during verification was accepted: %+v %v", got, err)
	}
	afterVerification = nil
	source.reply = target
	authority.cfg.TrustedImages = nil
	if _, err := authority.AuthorizeWorkloadOpening(t.Context(), key, pair, gate.ControllerID); !errors.Is(err, workloadfence.ErrUnavailable) {
		t.Fatalf("unconfigured OCI authority permitted trusted opening: %v", err)
	}
}

type trustedWorkloadRegistry func(context.Context, store.Environment, *ioriv1.ApplicationSpec) (string, time.Time, []registry.ManifestEvidence, error)

func (f trustedWorkloadRegistry) CheckWithPlatformEvidence(ctx context.Context, env store.Environment,
	app *ioriv1.ApplicationSpec) (string, time.Time, []registry.ManifestEvidence, error) {
	return f(ctx, env, app)
}

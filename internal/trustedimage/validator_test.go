// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package trustedimage

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/registry"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type checkFunc func(context.Context, store.Environment, *ioriv1.ApplicationSpec) (string, time.Time, []registry.ManifestEvidence, error)

func (f checkFunc) CheckWithPlatformEvidence(ctx context.Context, env store.Environment, application *ioriv1.ApplicationSpec) (string, time.Time, []registry.ManifestEvidence, error) {
	return f(ctx, env, application)
}

func TestCheckTrustedImageBindsTheNativeManifestAndEpoch(t *testing.T) {
	digest := func(letter string) string { return "sha256:" + strings.Repeat(letter, 64) }
	address := store.Address{AccountID: "acc", ProjectID: "prj", ApplicationID: "application", EnvironmentID: "environment"}
	for _, tc := range []struct {
		name         string
		edit         func(*ioriv1.TrustedBuildState, *spec.Image, *registry.ManifestEvidence, *time.Time)
		expected     error
		beforeLookup bool
	}{
		{name: "exact child manifest"},
		{name: "sibling repository", expected: ErrDenied, beforeLookup: true, edit: func(_ *ioriv1.TrustedBuildState, actual *spec.Image, _ *registry.ManifestEvidence, _ *time.Time) {
			actual.Repository = "team/neighbor"
		}},
		{name: "native image outside the index", expected: ErrDenied, edit: func(_ *ioriv1.TrustedBuildState, actual *spec.Image, _ *registry.ManifestEvidence, _ *time.Time) {
			actual.Digest = digest("f")
		}},
		{name: "other policy digest", expected: ErrUnavailable, edit: func(_ *ioriv1.TrustedBuildState, _ *spec.Image, proof *registry.ManifestEvidence, _ *time.Time) {
			proof.TrustedBuild.PolicyDigest = digest("f")
		}},
		{name: "other signed subject", expected: ErrUnavailable, edit: func(_ *ioriv1.TrustedBuildState, _ *spec.Image, proof *registry.ManifestEvidence, _ *time.Time) {
			proof.TrustedBuild.SubjectDigest = digest("f")
		}},
		{name: "expired decision", expected: ErrUnavailable, edit: func(_ *ioriv1.TrustedBuildState, _ *spec.Image, proof *registry.ManifestEvidence, expires *time.Time) {
			*expires = time.Now().Add(-time.Second)
			proof.TrustedBuild.UsableUntil = *expires
		}},
		{name: "pending policy change", expected: ErrUnavailable, beforeLookup: true, edit: func(state *ioriv1.TrustedBuildState, _ *spec.Image, _ *registry.ManifestEvidence, _ *time.Time) {
			state.Mode = "closed"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := &ioriv1.TrustedBuildState{Mode: "trusted", Generation: 7, AssignmentGeneration: 11,
				PolicyId: "attested", PolicyRevision: "p2", PolicyDigest: digest("a"), RequiredPlatforms: []string{"linux/amd64"}}
			declared := &ioriv1.ComponentSpec{ComponentId: "app", Image: "registry.iori.test/team/app@" + digest("b")}
			actual := spec.Image{Registry: "registry.iori.test", Repository: "team/app", Digest: digest("c")}
			expires := time.Now().Add(time.Minute)
			proof := registry.ManifestEvidence{ComponentID: "app", ImageReference: declared.GetImage(),
				Platforms: []registry.PlatformEvidence{{OS: "linux", Architecture: "amd64", ManifestDigest: actual.Digest}},
				TrustedBuild: &registry.TrustedBuildEvidence{Policy: registry.TrustedBuildPolicy{ID: "attested", Revision: "p2"},
					PolicyDigest: digest("a"), SubjectDigest: digest("b"), AttestationDigest: digest("d"), UsableUntil: expires}}
			if tc.edit != nil {
				tc.edit(state, &actual, &proof, &expires)
			}
			called := false
			validator := New(checkFunc(func(_ context.Context, env store.Environment, app *ioriv1.ApplicationSpec) (string, time.Time, []registry.ManifestEvidence, error) {
				called = true
				if env.Address != address || env.TrustedBuildGeneration != state.GetGeneration() ||
					env.TrustedBuildPolicyDigest != state.GetPolicyDigest() ||
					env.TrustedBuild != (store.TrustedBuildPolicy{ID: state.GetPolicyId(), Revision: state.GetPolicyRevision()}) ||
					!slices.Equal(env.Platforms, state.GetRequiredPlatforms()) || !slices.Equal(app.GetComponents(), []*ioriv1.ComponentSpec{declared}) {
					t.Fatalf("registry decision scope mismatch: %+v", env)
				}
				return "", expires, []registry.ManifestEvidence{proof}, nil
			}))
			got, err := validator.CheckTrustedImage(t.Context(), address, state, declared, actual)
			if !errors.Is(err, tc.expected) || (err == nil && !got.Equal(expires)) || (err != nil && !got.IsZero()) || called == tc.beforeLookup {
				t.Fatalf("decision expires at %v, err=%v, registry called=%t", got, err, called)
			}
		})
	}
}

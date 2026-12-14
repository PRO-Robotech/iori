// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package guardrender

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestProjectPreservesOnlyCanonicalRenderingInputs(t *testing.T) {
	target := renderTargetFixture(t)
	const privateMarker = "drop-unrelated-private-backend-field"
	unknown := protowire.AppendString(protowire.AppendTag(nil, 500, protowire.BytesType), privateMarker)
	target.ProtoReflect().SetUnknown(unknown)
	target.Target.Address.ProtoReflect().SetUnknown(unknown)
	target.Current.Spec.Components[0].Bindings[0].Ref.ProtoReflect().SetUnknown(unknown)
	target.TrustedBuildState = &ioriv1.TrustedBuildState{PolicyId: privateMarker}
	target.ActiveTrustedBuildBarrier = &ioriv1.TrustedBuildBarrierActivation{OperationId: privateMarker}
	target.WorkloadRetirements = []*ioriv1.WorkloadRetirement{{ComponentId: privateMarker}}
	target.MoreWorkloadRetirements = true
	target.Current.CreatedAt = timestamppb.Now()
	target.Current.ComponentFingerprints = []*ioriv1.ComponentFingerprint{{ComponentId: privateMarker}}

	wire, digest, err := Project(target)
	if err != nil || bytes.Contains(wire, []byte(privateMarker)) {
		t.Fatalf("projection failed or exported unrelated data: %v", err)
	}
	decoded, err := Verify(wire, digest)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Current.CreatedAt != nil || len(decoded.Current.ComponentFingerprints) != 0 || decoded.TrustedBuildState != nil ||
		decoded.ActiveTrustedBuildBarrier != nil || decoded.MoreWorkloadRetirements || len(decoded.WorkloadRetirements) != 0 {
		t.Fatal("renderer envelope contains fields outside its contract")
	}
	if !proto.Equal(decoded.Target.Address, &ioriv1.EnvironmentAddress{AccountId: "account-a", ProjectId: "project-a",
		ApplicationId: "iap-00000000000000001", EnvironmentId: "ien-00000000000000001"}) || decoded.Target.Generation != 4 ||
		decoded.Target.GetRevision() != 7 || decoded.Current.SpecDigest != target.Current.SpecDigest ||
		decoded.Current.NormalizationVersion != spec.Version3 || decoded.ProtectedTargetsDigest != target.ProtectedTargetsDigest {
		t.Fatal("renderer envelope did not retain exact assignment and specification")
	}
	web := decoded.Current.Spec.Components[0]
	if web.Args == nil || len(web.Args.Values) != 0 || !slices.Equal(web.Command.GetValues(), []string{"/app/serve"}) ||
		!proto.Equal(web.Route, target.Current.Spec.Components[0].Route) || web.Bindings[0].Ref.GetId() != "ise-0123456789abcdefg" ||
		len(web.Bindings[0].Ref.ProtoReflect().GetUnknown()) != 0 {
		t.Fatal("normalized declaration lost exact launch inputs or retained unknown fields")
	}
	if len(target.ProtoReflect().GetUnknown()) == 0 || len(target.Current.Spec.Components[0].Bindings[0].Ref.ProtoReflect().GetUnknown()) == 0 {
		t.Fatal("projection modified its source target")
	}
	normalized, err := spec.NormalizeV1(decoded.Current.Spec, decoded.Current.NormalizationVersion)
	if err != nil || normalized.Digest != target.Current.SpecDigest {
		t.Fatalf("decoded declaration is incompatible with renderer validation: %v", err)
	}
}

func TestRenderDigestTracksRetirementsUnderSameAssignmentAndSpec(t *testing.T) {
	target := renderTargetFixture(t)
	wire, digest, err := Project(target)
	if err != nil {
		t.Fatal(err)
	}
	reordered := proto.CloneOf(target)
	slices.Reverse(reordered.RouteRetirements)
	slices.Reverse(reordered.ProtectedTargets)
	reorderedWire, reorderedDigest, err := Project(reordered)
	if err != nil || reorderedDigest != digest || !bytes.Equal(reorderedWire, wire) {
		t.Fatalf("equivalent target sets changed the envelope: %v", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*ioriv1.ControllerTarget)
	}{
		{"new retirement for current route", func(t *ioriv1.ControllerTarget) {
			t.RouteRetirements = append(t.RouteRetirements, &ioriv1.RouteRetirement{
				Ref: proto.CloneOf(t.Current.Spec.Components[0].Route), RemovedAtRevision: 7,
			})
		}},
		{"settled retirement", func(t *ioriv1.ControllerTarget) { t.RouteRetirements = t.RouteRetirements[1:] }},
		{"changed version", func(t *ioriv1.ControllerTarget) { t.RouteRetirements[0].Ref.Version = "new" }},
		{"changed removal revision", func(t *ioriv1.ControllerTarget) { t.RouteRetirements[0].RemovedAtRevision-- }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := proto.CloneOf(target)
			tc.edit(changed)
			next, nextDigest, err := Project(changed)
			if err != nil || nextDigest == digest || changed.Current.SpecDigest != target.Current.SpecDigest ||
				!proto.Equal(changed.Target, target.Target) {
				t.Fatalf("retirement change was lost or inputs changed: %v", err)
			}
			if got, err := Verify(next, digest); got != nil || !errors.Is(err, ErrTarget) {
				t.Fatal("a valid but different render envelope matched the signed opening")
			}
		})
	}
}

func TestRenderTargetRejectsMalformedSourceAndNoncanonicalWire(t *testing.T) {
	target := renderTargetFixture(t)
	for _, tc := range []struct {
		name string
		edit func(*ioriv1.ControllerTarget)
	}{
		{"inactive target", func(t *ioriv1.ControllerTarget) { t.Target.Mode = "pending_barrier" }},
		{"inconsistent revision", func(t *ioriv1.ControllerTarget) { t.Current.Revision++ }},
		{"missing retirement", func(t *ioriv1.ControllerTarget) { t.RouteRetirements[0] = nil }},
		{"invalid route reference", func(t *ioriv1.ControllerTarget) { t.RouteRetirements[0].Ref.Id = "route/private" }},
		{"duplicate retirement", func(t *ioriv1.ControllerTarget) { t.RouteRetirements[1] = t.RouteRetirements[0] }},
		{"future retirement", func(t *ioriv1.ControllerTarget) { t.RouteRetirements[0].RemovedAtRevision = 8 }},
		{"wrong target digest", func(t *ioriv1.ControllerTarget) { t.ProtectedTargets[0].TargetId = "other" }},
		{"changed declaration", func(t *ioriv1.ControllerTarget) { t.Current.Spec.Components[0].Command.Values[0] = "/wrong" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := proto.CloneOf(target)
			tc.edit(changed)
			if wire, digest, err := Project(changed); wire != nil || digest != "" || !errors.Is(err, ErrTarget) {
				t.Fatalf("projected malformed source: %v", err)
			}
		})
	}
	wire, digest, err := Project(target)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Verify(wire, digest)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		edit func(*ioriv1.ControllerTarget)
	}{
		{"noncanonical retirement order", func(t *ioriv1.ControllerTarget) { slices.Reverse(t.RouteRetirements) }},
		{"noncanonical inventory order", func(t *ioriv1.ControllerTarget) { slices.Reverse(t.ProtectedTargets) }},
		{"known extra field", func(t *ioriv1.ControllerTarget) { t.MoreWorkloadRetirements = true }},
		{"nested unknown field", func(t *ioriv1.ControllerTarget) {
			unknown := protowire.AppendVarint(protowire.AppendTag(nil, 500, protowire.VarintType), 1)
			t.Current.Spec.Components[0].Route.ProtoReflect().SetUnknown(unknown)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := proto.CloneOf(decoded)
			tc.edit(changed)
			raw, err := (proto.MarshalOptions{Deterministic: true}).Marshal(changed)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := Verify(raw, envelopeDigest(raw)); got != nil || !errors.Is(err, ErrTarget) {
				t.Fatalf("accepted a noncanonical envelope even under its own digest: %v", err)
			}
		})
	}
	// Protobuf normally accepts repeated scalar fields. The authenticated
	// encoding has one exact byte representation and rejects duplicates.
	duplicate := protowire.AppendString(protowire.AppendTag(bytes.Clone(wire), 2, protowire.BytesType), "usable")
	for _, raw := range [][]byte{nil, duplicate, make([]byte, MaxEnvelopeBytes+1)} {
		if got, err := Verify(raw, envelopeDigest(raw)); got != nil || !errors.Is(err, ErrTarget) {
			t.Fatalf("accepted an invalid wire representation: %v", err)
		}
	}
}

func renderTargetFixture(t *testing.T) *ioriv1.ControllerTarget {
	t.Helper()
	application := &ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{{
		ComponentId: "web", Kind: "web", Image: "registry.site.test/apps/web@sha256:" + strings.Repeat("a", 64),
		ContainerPort: proto.Int32(8080), ReadinessProbe: &ioriv1.Probe{Port: 8080, Path: "/ready"},
		Route: &ioriv1.ExternalRef{Id: "live-route", Version: "v3"}, Command: &ioriv1.StringValues{Values: []string{"/app/serve"}},
		Args: &ioriv1.StringValues{}, Bindings: []*ioriv1.EnvBinding{{
			Kind: "secret", EnvName: "DATABASE_URL", Ref: &ioriv1.ExternalRef{Id: "ise-0123456789abcdefg", Version: "1"}, Key: "url",
		}},
	}}}
	decl, err := spec.NormalizeV1(application, spec.Version3)
	if err != nil {
		t.Fatal(err)
	}
	_, protected, ok := store.CanonicalFenceTargets([]store.FenceTarget{
		{Kind: "workloads", TargetID: "workload-a"}, {Kind: "routes", TargetID: "route-a"},
	})
	if !ok {
		t.Fatal("invalid test protected inventory")
	}
	return &ioriv1.ControllerTarget{
		Target: &ioriv1.ControllerTargetSummary{Address: &ioriv1.EnvironmentAddress{
			AccountId: "account-a", ProjectId: "project-a", ApplicationId: "iap-00000000000000001", EnvironmentId: "ien-00000000000000001",
		}, Generation: 4, Mode: "active", Revision: proto.Int64(7)},
		PlanState: "usable", Current: &ioriv1.SpecSnapshot{Revision: 7, SpecDigest: decl.Digest, NormalizationVersion: spec.Version3, Spec: application},
		ProtectedTargetsDigest: protected,
		ProtectedTargets:       []*ioriv1.FenceTarget{{Kind: "workloads", TargetId: "workload-a"}, {Kind: "routes", TargetId: "route-a"}},
		RouteRetirements: []*ioriv1.RouteRetirement{
			{Ref: &ioriv1.ExternalRef{Id: "route-a", Version: "r1"}, RemovedAtRevision: 5},
			{Ref: &ioriv1.ExternalRef{Id: "route-a", Version: "r2"}, RemovedAtRevision: 6},
		},
	}
}

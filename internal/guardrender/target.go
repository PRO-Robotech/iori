// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package guardrender carries the immutable inputs of the Deployment renderer
// from the Guard coordinator's current GetTarget within a signed observation.
package guardrender

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// MaxEnvelopeBytes matches the private GetTarget transport's protobuf limit.
// A JSON carrier must also budget for base64 expansion of these bytes.
const MaxEnvelopeBytes = 4 << 20

var ErrTarget = errors.New("invalid Guard render target")

// Project builds the canonical metadata envelope and its domain-separated
// digest from an authenticated current target. It copies the known, normalized
// application declaration used by the stock renderer, including literal
// command and argument overrides and references to external values. Values
// resolved by providers and authorization credentials are outside this input.
// The caller signs the digest in the observation and sends the envelope only
// to the authenticated Guard. Trusted-build state is pinned independently.
func Project(source *ioriv1.ControllerTarget) (envelope []byte, digest string, err error) {
	summary, snapshot := source.GetTarget(), source.GetCurrent()
	address := summary.GetAddress()
	if source.GetPlanState() != "usable" || summary.GetMode() != "active" || summary.GetGeneration() <= 0 ||
		snapshot.GetRevision() <= 0 || summary.GetRevision() != snapshot.GetRevision() ||
		!jwsv1.ValidID(address.GetAccountId()) || !jwsv1.ValidID(address.GetProjectId()) ||
		!jwsv1.ValidApplicationID(address.GetApplicationId()) || !jwsv1.ValidEnvironmentID(address.GetEnvironmentId()) ||
		snapshot.GetSpec() == nil || proto.Size(snapshot.GetSpec()) > MaxEnvelopeBytes {
		return nil, "", ErrTarget
	}
	inventory, ok := protectedTargets(source)
	if !ok {
		return nil, "", ErrTarget
	}
	retirements, ok := routeRetirements(source.GetRouteRetirements(), snapshot.GetRevision())
	if !ok {
		return nil, "", ErrTarget
	}
	decl, err := spec.NormalizeV1(snapshot.GetSpec(), snapshot.GetNormalizationVersion())
	if err != nil || decl.Digest != snapshot.GetSpecDigest() {
		return nil, "", ErrTarget
	}
	// Start from the stock canonical JSON so nested protobuf unknown fields
	// cannot travel with a declaration whose known-fields digest is unchanged.
	knownSpec := new(ioriv1.ApplicationSpec)
	if (protojson.UnmarshalOptions{RecursionLimit: 32}).Unmarshal(decl.JSON, knownSpec) != nil {
		return nil, "", ErrTarget
	}
	target := &ioriv1.ControllerTarget{
		Target: &ioriv1.ControllerTargetSummary{Address: &ioriv1.EnvironmentAddress{
			AccountId: address.GetAccountId(), ProjectId: address.GetProjectId(),
			ApplicationId: address.GetApplicationId(), EnvironmentId: address.GetEnvironmentId(),
		}, Generation: summary.GetGeneration(), Mode: "active", Revision: proto.Int64(snapshot.GetRevision())},
		PlanState:              "usable",
		RouteRetirements:       retirements,
		ProtectedTargets:       inventory,
		ProtectedTargetsDigest: source.GetProtectedTargetsDigest(),
		Current: &ioriv1.SpecSnapshot{Revision: snapshot.GetRevision(), SpecDigest: decl.Digest,
			NormalizationVersion: snapshot.GetNormalizationVersion(), Spec: knownSpec},
	}
	envelope, err = (proto.MarshalOptions{Deterministic: true}).Marshal(target)
	if err != nil || len(envelope) > MaxEnvelopeBytes {
		return nil, "", ErrTarget
	}
	return envelope, envelopeDigest(envelope), nil
}

// Verify authenticates the bytes against the digest obtained from the signed
// opening. It accepts only the exact canonical projection, rejecting unknown
// and extra fields, alternate encodings and noncanonical repeated-field order.
// The returned independent target is suitable for the stock renderer.
func Verify(envelope []byte, expectedDigest string) (*ioriv1.ControllerTarget, error) {
	if len(envelope) == 0 || len(envelope) > MaxEnvelopeBytes || envelopeDigest(envelope) != expectedDigest {
		return nil, ErrTarget
	}
	var target ioriv1.ControllerTarget
	if (proto.UnmarshalOptions{RecursionLimit: 32}).Unmarshal(envelope, &target) != nil {
		return nil, ErrTarget
	}
	canonical, _, err := Project(&target)
	if err != nil || !bytes.Equal(canonical, envelope) {
		return nil, ErrTarget
	}
	return &target, nil
}

func envelopeDigest(envelope []byte) string {
	h := sha256.New()
	h.Write([]byte("iori-guard-render-target/v1\x00"))
	h.Write(envelope)
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

func protectedTargets(source *ioriv1.ControllerTarget) ([]*ioriv1.FenceTarget, bool) {
	input := source.GetProtectedTargets()
	if len(input) == 0 || len(input) > store.MaxFenceTargets {
		return nil, false
	}
	refs := make([]store.FenceTarget, len(input))
	for i, item := range input {
		refs[i] = store.FenceTarget{Kind: item.GetKind(), TargetID: item.GetTargetId()}
	}
	refs, digest, ok := store.CanonicalFenceTargets(refs)
	if !ok || digest != source.GetProtectedTargetsDigest() {
		return nil, false
	}
	out := make([]*ioriv1.FenceTarget, len(refs))
	for i, ref := range refs {
		out[i] = &ioriv1.FenceTarget{Kind: ref.Kind, TargetId: ref.TargetID}
	}
	return out, true
}

func routeRetirements(input []*ioriv1.RouteRetirement, revision int64) ([]*ioriv1.RouteRetirement, bool) {
	if len(input) > store.MaxRouteRetirements {
		return nil, false
	}
	out := make([]*ioriv1.RouteRetirement, 0, len(input))
	seen := make(map[[2]string]struct{}, len(input))
	for _, retirement := range input {
		ref, removedAt := retirement.GetRef(), retirement.GetRemovedAtRevision()
		id, version := ref.GetId(), ref.GetVersion()
		identity := [2]string{id, version}
		_, duplicate := seen[identity]
		if !jwsv1.ValidID(id) || !jwsv1.ValidID(version) || removedAt <= 0 || removedAt > revision || duplicate {
			return nil, false
		}
		seen[identity] = struct{}{}
		out = append(out, &ioriv1.RouteRetirement{
			Ref: &ioriv1.ExternalRef{Id: id, Version: version}, RemovedAtRevision: removedAt,
		})
	}
	slices.SortFunc(out, func(a, b *ioriv1.RouteRetirement) int {
		if order := strings.Compare(a.Ref.Id, b.Ref.Id); order != 0 {
			return order
		}
		return strings.Compare(a.Ref.Version, b.Ref.Version)
	})
	return out, true
}

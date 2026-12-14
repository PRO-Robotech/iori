//go:build linux && amd64

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apigrpc

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/google/uuid"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	nativeGuardJoinInputFile           = "IORI_TEST_NATIVE_GUARD_JOIN_INPUT_FILE"
	nativeGuardProjectionProfileDigest = "IORI_D6_NATIVE_PROJECTION_PROFILE_DIGEST"
	nativeGuardProjectionVaultOrigin   = "IORI_D6_NATIVE_PROJECTION_VAULT_ORIGIN"
)

type nativeGuardJoinInput struct {
	key               workloadfence.Key
	object            workloadfence.Object
	serviceAccountUID string
	labels            map[string]string
	target            *ioriv1.ControllerTarget
	seed              joinedEffectServiceSeed
	record            effectreadback.ApprovedWorkloadPlan
}

func TestNativeGuardDeploymentPostgresJoin(t *testing.T) {
	path := os.Getenv(nativeGuardJoinInputFile)
	if path == "" {
		t.Skip("requires the private rendered native Guard join input")
	}
	release := readNativeGuardJoinInput(t, path)
	svc := openJoinedEffectServiceWithSeed(t, release.seed)
	actor, err := svc.authority.Authenticate(t.Context(), joinedEffectGuardBearer)
	if err != nil {
		t.Fatal("cannot authenticate the fixture controller")
	}
	ctx := service.WithAttempt(t.Context(), actor, uuid.NewString(), "", store.PrivateAudience)
	current, err := svc.Controller.GetTarget(ctx, &ioriv1.GetTargetRequest{EnvironmentId: release.key.Address.EnvironmentID})
	if err != nil || !proto.Equal(current.GetTarget(), release.target.GetTarget()) || current.GetPlanState() != release.target.GetPlanState() ||
		current.GetProtectedTargetsDigest() != release.record.Selection.Scope.ProtectedTargetsDigest ||
		current.GetCurrent().GetNormalizationVersion() != release.seed.normalizationVersion ||
		current.GetCurrent().GetSpecDigest() != release.seed.declaration.Digest ||
		!proto.Equal(current.GetCurrent().GetSpec(), release.seed.declaration.Spec) {
		t.Fatal("Iori did not read back the exact rendered declaration and active assignment from PostgreSQL")
	}
	if !proto.Equal(current.GetTrustedBuildState(), release.target.GetTrustedBuildState()) ||
		!proto.Equal(current.GetActiveTrustedBuildBarrier(), release.target.GetActiveTrustedBuildBarrier()) {
		t.Fatal("Iori trusted-build state differs from the rendered target")
	}
	plans := openJoinedNativePlanStore(t, svc, &effectTrace{})
	persistNativeGuardJoinedPlan(t, plans, release)
	t.Logf("verified rendered assignment generation %d and revision %d in Iori and the restricted Plan store",
		release.seed.scope.AssignmentGeneration, release.seed.scope.SpecRevision)
}

func readNativeGuardJoinInput(t *testing.T, path string) nativeGuardJoinInput {
	t.Helper()
	if !filepath.IsAbs(path) {
		t.Fatal("native Guard join input path must be absolute")
	}
	raw, err := trustedfile.Read(path, 1<<20, true)
	if err != nil {
		t.Fatal("cannot read the private rendered native Guard join input")
	}
	var encoded struct {
		Version  int    `json:"version"`
		Source   string `json:"source"`
		Renderer struct {
			Key               workloadfence.Key    `json:"key"`
			Object            workloadfence.Object `json:"object"`
			ComponentID       string               `json:"componentId"`
			ServiceAccountUID string               `json:"serviceAccountUid"`
			Labels            map[string]string    `json:"labels"`
		} `json:"renderer"`
		Target            json.RawMessage              `json:"target"`
		Plan              *effectreadback.WorkloadPlan `json:"plan"`
		MaterialAuthority struct {
			VaultOrigin string `json:"vaultOrigin"`
		} `json:"materialAuthority"`
	}
	if json.Unmarshal(raw, &encoded) != nil || encoded.Version != 1 || encoded.Plan == nil {
		t.Fatal("invalid versioned native Guard join input")
	}
	target := new(ioriv1.ControllerTarget)
	if protojson.Unmarshal(encoded.Target, target) != nil {
		t.Fatal("invalid ControllerTarget in native Guard join input")
	}
	plan, key, object := encoded.Plan, encoded.Renderer.Key, encoded.Renderer.Object
	profile, origin := os.Getenv(nativeGuardProjectionProfileDigest), os.Getenv(nativeGuardProjectionVaultOrigin)
	if profile != "" || origin != "" {
		if profile == "" || origin == "" {
			t.Fatal("native Guard join requires both measured Vault profile and origin pins")
		}
		if plan.ProfileDigest != profile || encoded.MaterialAuthority.VaultOrigin != origin {
			t.Fatal("rendered Plan and material authority disagree with the measured Vault profile or origin")
		}
	}
	if plan.ACLDigest == "" {
		t.Fatal("native Guard Plan requires the installed Projection ACL digest in the rendered join input")
	}
	sourceDigest := sha256.Sum256([]byte(plan.LaunchPlanDigest + "\x00" + plan.ACLDigest))
	if encoded.Source != hex.EncodeToString(sourceDigest[:]) {
		t.Fatal("native Guard source pin does not cover the rendered launch and Projection ACL")
	}
	summary, snapshot := target.GetTarget(), target.GetCurrent()
	wireAddress := summary.GetAddress()
	address := store.Address{
		AccountID: wireAddress.GetAccountId(), ProjectID: wireAddress.GetProjectId(),
		ApplicationID: wireAddress.GetApplicationId(), EnvironmentID: wireAddress.GetEnvironmentId(),
	}
	pinned := make([]store.FenceTarget, 0, len(target.GetProtectedTargets()))
	for _, item := range target.GetProtectedTargets() {
		pinned = append(pinned, store.FenceTarget{Kind: item.GetKind(), TargetID: item.GetTargetId()})
	}
	targets, digest, ok := store.CanonicalFenceTargets(pinned)
	selected := store.FenceTarget{Kind: "workloads", TargetID: key.TargetID}
	scope := statusevidence.Scope{Address: address, AssignmentGeneration: summary.GetGeneration(),
		SpecRevision: snapshot.GetRevision(), ProtectedTargetsDigest: digest}
	if !ok || len(targets) != 1 || targets[0] != selected || digest != target.GetProtectedTargetsDigest() ||
		key.Address != address || key.OwnerID == "" || summary.GetMode() != "active" || target.GetPlanState() != "usable" ||
		scope.AssignmentGeneration <= 0 || scope.SpecRevision <= 0 || summary.GetRevision() != scope.SpecRevision ||
		plan.Scope != scope || plan.Target != selected || plan.ComponentID != encoded.Renderer.ComponentID ||
		object.Namespace != address.AccountID || object.Name == "" || object.UID == "" ||
		plan.ClusterID != object.ClusterID || plan.NamespaceUID != object.NamespaceUID ||
		plan.ServiceAccountUID != encoded.Renderer.ServiceAccountUID || plan.DirectDelivery == nil {
		t.Fatal("rendered Iori target, Plan and live workload pins disagree")
	}
	normalized, err := spec.NormalizeV1(snapshot.GetSpec(), snapshot.GetNormalizationVersion())
	if err != nil || normalized.Digest != snapshot.GetSpecDigest() || !matchesNativeGuardPlanBindings(normalized.Spec, plan) {
		t.Fatal("rendered Plan does not match the canonical Iori declaration")
	}
	record := canonicalNativeGuardPlan(t, key, plan)
	return nativeGuardJoinInput{
		key: key, object: object, serviceAccountUID: encoded.Renderer.ServiceAccountUID, labels: encoded.Renderer.Labels,
		target: target, record: record,
		seed: joinedEffectServiceSeed{scope: scope, targetID: selected.TargetID, componentID: plan.ComponentID, targets: targets,
			normalizationVersion: snapshot.GetNormalizationVersion(), declaration: normalized},
	}
}

func matchesNativeGuardPlanBindings(declaration *ioriv1.ApplicationSpec, plan *effectreadback.WorkloadPlan) bool {
	index := slices.IndexFunc(declaration.GetComponents(), func(component *ioriv1.ComponentSpec) bool {
		return component.GetComponentId() == plan.ComponentID
	})
	if index < 0 || declaration.GetComponents()[index].GetKind() == "job" {
		return false
	}
	bindings := declaration.GetComponents()[index].GetBindings()
	if len(bindings) != len(plan.Bindings) {
		return false
	}
	for _, b := range bindings {
		if !slices.Contains(plan.Bindings, statusevidence.Binding{
			Kind: b.GetKind(), ID: b.GetRef().GetId(), Version: b.GetRef().GetVersion(), Slot: b.GetEnvName(),
		}) {
			return false
		}
	}
	return true
}

func canonicalNativeGuardPlan(t *testing.T, key workloadfence.Key, plan *effectreadback.WorkloadPlan) effectreadback.ApprovedWorkloadPlan {
	t.Helper()
	type binding struct {
		Kind    string `json:"kind"`
		ID      string `json:"id"`
		Version string `json:"version"`
		Slot    string `json:"slot"`
	}
	bindings := make([]binding, 0, len(plan.Bindings))
	for _, entry := range plan.Bindings {
		bindings = append(bindings, binding{Kind: entry.Kind, ID: entry.ID, Version: entry.Version, Slot: entry.Slot})
	}
	raw, err := json.Marshal(struct {
		ProfileID         string                                 `json:"profileId"`
		ClusterID         string                                 `json:"clusterId"`
		NamespaceUID      string                                 `json:"namespaceUid"`
		ServiceAccountUID string                                 `json:"serviceAccountUid"`
		VaultAuthMount    string                                 `json:"vaultAuthMount"`
		VaultRole         string                                 `json:"vaultRole"`
		VaultAudience     string                                 `json:"vaultAudience"`
		ACLDigest         string                                 `json:"aclDigest"`
		LaunchPlanDigest  string                                 `json:"launchPlanDigest"`
		ProfileDigest     string                                 `json:"profileDigest"`
		Bindings          []binding                              `json:"bindings"`
		Render            []effectreadback.WorkloadRenderBinding `json:"render"`
		DirectDelivery    *effectreadback.DirectDeliveryPlan     `json:"directDelivery"`
	}{
		ProfileID: plan.ProfileID, ClusterID: plan.ClusterID, NamespaceUID: plan.NamespaceUID, ServiceAccountUID: plan.ServiceAccountUID,
		VaultAuthMount: plan.VaultAuthMount, VaultRole: plan.VaultRole, VaultAudience: plan.VaultAudience, ACLDigest: plan.ACLDigest,
		LaunchPlanDigest: plan.LaunchPlanDigest, ProfileDigest: plan.ProfileDigest, Bindings: bindings, Render: plan.Render,
		DirectDelivery: plan.DirectDelivery,
	})
	if err != nil {
		t.Fatal("cannot encode the rendered Plan for approval")
	}
	record := effectreadback.ApprovedWorkloadPlan{
		Selection: effectreadback.WorkloadProfileQuery{InstallationID: key.InstallationID, Scope: plan.Scope,
			Target: plan.Target, ComponentID: plan.ComponentID, ProfileID: plan.ProfileID},
		Data: raw,
	}
	record.Data, err = effectreadback.CanonicalApprovedWorkloadPlan(record)
	if err != nil {
		t.Fatal("rendered Plan is outside the approved Plan store contract")
	}
	return record
}

func persistNativeGuardJoinedPlan(t *testing.T, plans joinedPlanStore, release nativeGuardJoinInput) {
	t.Helper()
	record := release.record
	saved, err := plans.PutApprovedWorkloadPlan(t.Context(), record)
	if err != nil || saved.ApprovedAt.IsZero() || saved.Selection != record.Selection || !bytes.Equal(saved.Data, record.Data) {
		t.Fatal("the restricted PostgreSQL login did not persist the exact rendered Plan")
	}
	found, err := plans.FindApprovedWorkloadPlan(t.Context(), record.Selection)
	if err != nil || found == nil || found.Selection != record.Selection || !found.ApprovedAt.Equal(saved.ApprovedAt) ||
		!bytes.Equal(found.Data, record.Data) {
		t.Fatal("the restricted PostgreSQL login did not read back the exact rendered Plan")
	}
	decoded, err := effectreadback.DecodeApprovedWorkloadPlanSnapshot(record.Selection, *found)
	if err != nil || decoded == nil || decoded.SnapshotID == "" {
		t.Fatal("the Plan owner cannot decode the PostgreSQL readback")
	}
	if roundtrip := canonicalNativeGuardPlan(t, release.key, decoded); roundtrip.Selection != record.Selection || !bytes.Equal(roundtrip.Data, record.Data) {
		t.Fatal("the decoded Plan differs from the renderer's Plan")
	}
}

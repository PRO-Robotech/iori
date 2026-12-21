//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadplans"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const foreignDatabaseProfileDigest = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

func TestDatabaseMetadataWorkloadResolverPinsInstalledGuard(t *testing.T) {
	database := metadataDispatchVault()
	primary := database
	primary.KVMount = "iori-kv"
	guard := &nativeWorkloadObservation{
		endpoint: primary, config: nativeVaultWorkloadObservation{DatabaseMounts: []string{database.KVMount}},
		workloadFacts: &workloadObservationClient{}, fence: &effectreadback.WorkloadFenceClient{},
		plans: &workloadplans.PostgresDeploymentPodAdmissionReader{},
	}
	read := func(context.Context, dborderowner.Scope) (*ioriv1.ControllerTarget, error) {
		t.Fatal("startup attempted a tenant target read")
		return nil, dborderowner.ErrUnavailable
	}
	if resolve, err := guard.databaseMetadataWorkloadResolver("worker", database, read); err != nil || resolve == nil {
		t.Fatalf("guard profile failed to open: %v", err)
	}
	missingSource := *guard
	missingSource.workloadFacts = nil
	if resolve, err := missingSource.databaseMetadataWorkloadResolver("worker", database, read); !errors.Is(err, dborderowner.ErrInvalid) || resolve != nil {
		t.Fatalf("guard without controller observations opened: %v", err)
	}
	for _, endpoint := range []vaultkv.Endpoint{
		primary,
		{Origin: "https://other.example", KVMount: database.KVMount, AuthMode: database.AuthMode},
		{Origin: database.Origin, Namespace: "other", KVMount: database.KVMount, AuthMode: database.AuthMode},
		{Origin: database.Origin, KVMount: database.KVMount, AuthMode: vaultkv.AuthKanameJWT},
	} {
		if resolve, err := guard.databaseMetadataWorkloadResolver("worker", endpoint, read); !errors.Is(err, dborderowner.ErrInvalid) || resolve != nil {
			t.Fatalf("foreign database endpoint %+v accepted: %v", endpoint, err)
		}
	}
	if resolve, err := guard.databaseMetadataWorkloadResolver("worker", database, nil); !errors.Is(err, dborderowner.ErrInvalid) || resolve != nil {
		t.Fatalf("missing target authority accepted: %v", err)
	}
}

func TestDatabaseMetadataWorkloadProfileRejectsUntrustedSelectors(t *testing.T) {
	for _, tc := range []struct {
		name        string
		editScope   func(*workloaddelivery.Scope)
		editTarget  func(*ioriv1.ControllerTarget)
		editFence   func(*effectreadback.WorkloadFenceObservation)
		targetError error
		fenceError  error
		want        error
		wantReads   []string
	}{
		{name: "installed profile", wantReads: []string{"target", "fence"}},
		{name: "installation", editScope: func(s *workloaddelivery.Scope) { s.InstallationID = "elsewhere" }, want: dborderowner.ErrNotFound},
		{name: "cluster", editScope: func(s *workloaddelivery.Scope) { s.ClusterID = "elsewhere" }, want: dborderowner.ErrNotFound},
		{name: "mount namespace", editScope: func(s *workloaddelivery.Scope) { s.VaultNamespace = "elsewhere" }, want: dborderowner.ErrNotFound},
		{name: "component", editScope: func(s *workloaddelivery.Scope) { s.ComponentID = "other" }, want: dborderowner.ErrNotFound},
		{name: "profile ID", editScope: func(s *workloaddelivery.Scope) { s.ProfileID = "other" }, want: dborderowner.ErrNotFound},
		{name: "profile digest", editScope: func(s *workloaddelivery.Scope) { s.ProfileDigest = foreignDatabaseProfileDigest }, want: dborderowner.ErrNotFound},
		{name: "invalid launch digest", editScope: func(s *workloaddelivery.Scope) { s.LaunchPlanDigest = "other" }, want: dborderowner.ErrNotFound},
		{name: "withdrawn", targetError: dborderowner.ErrDenied, want: dborderowner.ErrNotFound, wantReads: []string{"target"}},
		{name: "target unavailable", targetError: dborderowner.ErrUnavailable, want: dborderowner.ErrUnavailable, wantReads: []string{"target"}},
		{name: "wrong account", editTarget: func(t *ioriv1.ControllerTarget) { t.Target.Address.AccountId = "acc00000000000000002" }, want: dborderowner.ErrNotFound, wantReads: []string{"target"}},
		{name: "wrong project", editTarget: func(t *ioriv1.ControllerTarget) { t.Target.Address.ProjectId = "prj00000000000000002" }, want: dborderowner.ErrNotFound, wantReads: []string{"target"}},
		{name: "wrong application", editTarget: func(t *ioriv1.ControllerTarget) { t.Target.Address.ApplicationId = "iap-00000000000000002" }, want: dborderowner.ErrNotFound, wantReads: []string{"target"}},
		{name: "wrong environment", editTarget: func(t *ioriv1.ControllerTarget) { t.Target.Address.EnvironmentId = "ien-00000000000000002" }, want: dborderowner.ErrNotFound, wantReads: []string{"target"}},
		{name: "wrong target", editTarget: func(t *ioriv1.ControllerTarget) { t.ProtectedTargets[0].TargetId = "other" }, want: dborderowner.ErrNotFound, wantReads: []string{"target"}},
		{name: "wrong target digest", editTarget: func(t *ioriv1.ControllerTarget) { t.ProtectedTargetsDigest = foreignDatabaseProfileDigest }, want: dborderowner.ErrNotFound, wantReads: []string{"target"}},
		{name: "generation", editScope: func(s *workloaddelivery.Scope) { s.AssignmentGeneration = "2" }, want: dborderowner.ErrNotFound, wantReads: []string{"target"}},
		{name: "revision", editScope: func(s *workloaddelivery.Scope) { s.Revision = "2" }, want: dborderowner.ErrNotFound, wantReads: []string{"target"}},
		{name: "missing enrollment", editTarget: func(t *ioriv1.ControllerTarget) { t.LiveWorkloadIdentity = nil }, want: dborderowner.ErrNotFound, wantReads: []string{"target"}},
		{name: "expired enrollment", editTarget: func(t *ioriv1.ControllerTarget) {
			t.LiveWorkloadIdentity.ExpiresAt = timestamppb.New(time.Now().Add(-time.Second))
		}, want: dborderowner.ErrNotFound, wantReads: []string{"target"}},
		{name: "foreign audience", editTarget: func(t *ioriv1.ControllerTarget) { t.LiveWorkloadIdentity.Audience = "urn:elsewhere" }, want: dborderowner.ErrNotFound, wantReads: []string{"target"}},
		{name: "foreign enrollment cluster", editTarget: func(t *ioriv1.ControllerTarget) { t.LiveWorkloadIdentity.ClusterId = "elsewhere" }, want: dborderowner.ErrNotFound, wantReads: []string{"target"}},
		{name: "wrong service account type", editTarget: func(t *ioriv1.ControllerTarget) {
			t.LiveWorkloadIdentity.ServiceAccountId = t.LiveWorkloadIdentity.ClientId
		}, want: dborderowner.ErrNotFound, wantReads: []string{"target"}},
		{name: "wrong client type", editTarget: func(t *ioriv1.ControllerTarget) {
			t.LiveWorkloadIdentity.ClientId = t.LiveWorkloadIdentity.ServiceAccountId
		}, want: dborderowner.ErrNotFound, wantReads: []string{"target"}},
		{name: "wrong Namespace UID", editScope: func(s *workloaddelivery.Scope) { s.NamespaceUID = s.ServiceAccountUID }, want: dborderowner.ErrNotFound, wantReads: []string{"target", "fence"}},
		{name: "wrong ServiceAccount UID", editScope: func(s *workloaddelivery.Scope) { s.ServiceAccountUID = s.NamespaceUID }, want: dborderowner.ErrNotFound, wantReads: []string{"target", "fence"}},
		{name: "wrong fence cluster", editFence: func(f *effectreadback.WorkloadFenceObservation) { f.WorkloadIdentity.ClusterID = "elsewhere" }, want: dborderowner.ErrUnavailable, wantReads: []string{"target", "fence"}},
		{name: "fence unreadable", fenceError: dborderowner.ErrUnavailable, want: dborderowner.ErrUnavailable, wantReads: []string{"target", "fence"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDatabaseMetadataProfileFixture(t)
			selector := f.selector
			if tc.editScope != nil {
				tc.editScope(&selector)
			}
			if tc.editTarget != nil {
				tc.editTarget(f.target)
			}
			if tc.editFence != nil {
				tc.editFence(&f.fence)
			}
			f.targetError, f.fenceError = tc.targetError, tc.fenceError
			profile, err := f.profiles.resolve(t.Context(), selector)
			if !errors.Is(err, tc.want) || !slices.Equal(f.reads, tc.wantReads) {
				t.Fatalf("resolution error=%v, reads=%v, want error=%v, reads=%v", err, f.reads, tc.want, tc.wantReads)
			}
			if tc.want != nil {
				if profile != (dbordereffect.DatabaseComponentProfile{}) {
					t.Fatalf("unverified selector returned profile: %+v", profile)
				}
				return
			}
			template := f.profiles.profile
			template.Targets, template.Launch = profile.Targets, profile.Launch
			template.Material, template.PreparationIdentity = profile.Material, profile.PreparationIdentity
			material, ok := profile.Material.(*databaseMetadataControllerMaterial)
			if profile != template || profile.Targets == nil || profile.Launch == nil || !ok || profile.PreparationIdentity != material ||
				material.source.client != f.profiles.controller.workloadFacts {
				t.Fatalf("installed profile was altered or incomplete: %+v", profile)
			}
			current, err := profile.Targets.GetTarget(t.Context(), selector.EnvironmentID)
			if err != nil || !proto.Equal(current, f.target) || !slices.Equal(f.reads, []string{"target", "fence", "target"}) {
				t.Fatalf("preparation did not re-read live enrollment: %v, %v", err, f.reads)
			}
			f.target.LiveWorkloadIdentity.ClientId = "soc00000000000000002"
			if changed, err := profile.Targets.GetTarget(t.Context(), selector.EnvironmentID); changed != nil || !errors.Is(err, dborderowner.ErrUnavailable) {
				t.Fatalf("retained profile accepted changed Kaname client: %v, %v", changed, err)
			}
		})
	}
}

func TestDatabaseMetadataWorkloadProfileVerifiesSealedPlan(t *testing.T) {
	for _, tc := range []struct {
		name      string
		change    func(*databaseMetadataProfileFixture, *workloaddelivery.Scope)
		wantReads []string
		wantPlan  bool
		wantError bool
	}{
		{name: "matching", wantReads: []string{"target", "fence", "plan", "material", "fence"}, wantPlan: true},
		{name: "foreign digest", change: func(_ *databaseMetadataProfileFixture, s *workloaddelivery.Scope) {
			s.LaunchPlanDigest = foreignDatabaseProfileDigest
		}, wantReads: []string{"target", "fence", "plan", "fence"}},
		{name: "missing plan", change: func(f *databaseMetadataProfileFixture, _ *workloaddelivery.Scope) { f.plan = nil },
			wantReads: []string{"target", "fence", "plan", "fence"}},
		{name: "material mismatch", change: func(f *databaseMetadataProfileFixture, _ *workloaddelivery.Scope) { f.materialMatch = false },
			wantReads: []string{"target", "fence", "plan", "material", "fence"}},
		{name: "recreated Deployment", change: func(f *databaseMetadataProfileFixture, _ *workloaddelivery.Scope) { f.replaceDeployment = true },
			wantReads: []string{"target", "fence", "plan", "material", "fence"}, wantError: true},
		{name: "rotated enrollment", change: func(f *databaseMetadataProfileFixture, _ *workloaddelivery.Scope) { f.rotateEnrollment = true },
			wantReads: []string{"target"}, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDatabaseMetadataProfileFixture(t)
			selector := f.selector
			selector.LaunchPlanDigest = selector.ProfileDigest
			f.approvePlan(t, f.workloadPlan(selector.LaunchPlanDigest))
			f.materialMatch = true
			if tc.change != nil {
				tc.change(f, &selector)
			}
			profile, err := f.profiles.resolve(t.Context(), selector)
			if err != nil {
				t.Fatal(err)
			}
			f.reads = nil
			if f.rotateEnrollment {
				f.target.LiveWorkloadIdentity.ServiceAccountId = "sva00000000000000002"
			}
			observed := false
			err = profile.Launch.ObserveActiveLaunch(t.Context(), f.key, selector.ComponentID, selector.ProfileID,
				func(_ context.Context, target *ioriv1.ControllerTarget, plan *effectreadback.WorkloadPlan) error {
					observed = true
					if !proto.Equal(target, f.target) || plan.LaunchPlanDigest != selector.LaunchPlanDigest || plan.SnapshotID == "" {
						t.Fatal("callback received an unbound target or plan")
					}
					return nil
				})
			if observed != tc.wantPlan || (err != nil) != tc.wantError || !slices.Equal(f.reads, tc.wantReads) {
				t.Fatalf("observed=%t, error=%v, reads=%v, want %t/%t/%v", observed, err, f.reads, tc.wantPlan, tc.wantError, tc.wantReads)
			}
		})
	}
}

func TestDatabaseMetadataWorkloadUsesControllerMaterial(t *testing.T) {
	f := newDatabaseMetadataProfileFixture(t)
	selector := f.selector
	selector.LaunchPlanDigest = selector.ProfileDigest
	plan := f.workloadPlan(selector.LaunchPlanDigest)
	plan.Render[0].FileName = "binding-database_url.json"
	bindings, ok := plan.DeliveryBindings()
	if !ok {
		t.Fatal("invalid approved plan bindings")
	}
	caFile, _ := writeTLSFiles(t, t.TempDir())
	ca, err := os.ReadFile(caFile)
	if err != nil {
		t.Fatal(err)
	}
	const ownerOrigin = "https://delivery.example"
	vault := metadataDispatchVault()
	vault.KVMount = "iori-kv"
	live := f.target.GetLiveWorkloadIdentity()
	config, err := json.Marshal(workloaddelivery.FileConfig{
		Delivery: workloaddelivery.Config{
			Version: 1, Scope: selector, KanameOrigin: plan.DirectDelivery.FederationTokenAudience, VaultOrigin: vault.Origin,
			SubjectTokenAudience: plan.DirectDelivery.SubjectTokenAudience, VaultAudience: plan.VaultAudience,
			Issuer: plan.DirectDelivery.FederationTokenAudience, SubjectID: "service_account:" + live.GetServiceAccountId(),
			KeyID: live.GetClientId(), Bindings: bindings,
		},
		PodUIDFile:    workloaddelivery.InputMount + "/" + workloaddelivery.PodUIDFileName,
		AssertionFile: workloaddelivery.InputMount + "/" + workloaddelivery.TokenFileName,
		Protected:     &workloaddelivery.ProtectedOwner{Origin: ownerOrigin, FederationTokenAudience: plan.DirectDelivery.FederationTokenAudience},
	})
	if err != nil {
		t.Fatal(err)
	}
	digest := workloaddelivery.ProtectedMaterialDigest(config, ca)
	plan.DirectDelivery.ConfigMap = workloaddelivery.MaterialConfigMapName(digest)
	plan.DirectDelivery.MaterialDigest = digest
	f.approvePlan(t, plan)
	f.materialMatch = true
	state := workloadfence.ObjectState{Object: databaseMetadataDeployment(f.key, f.fence.WorkloadIdentity),
		ServiceAccountUID: selector.ServiceAccountUID, ResourceVersion: "1", Gate: "open", Command: "none"}
	var physicalReads, materialReads int
	materialMatches, unavailable := true, false
	f.profiles.controller = &nativeWorkloadObservation{
		config: nativeVaultWorkloadObservation{SubjectTokenAudience: plan.DirectDelivery.SubjectTokenAudience,
			DatabaseMounts: []string{"database"}, DeliveryOrigin: ownerOrigin},
		profile:  protectedObservationProfile{ID: plan.ProfileID, Digest: plan.ProfileDigest, VaultAudience: plan.VaultAudience},
		issuer:   plan.DirectDelivery.FederationTokenAudience,
		endpoint: vault, deliveryCA: ca,
		workloadFacts: &workloadObservationClient{scope: workloadFactFixture().Scope, timeout: time.Second,
			post: func(_ context.Context, raw []byte) ([]byte, int, error) {
				var q workloadFactRequest
				if !decodeDatabaseOwnerPacket(raw, &q) {
					t.Fatal("invalid controller request")
				}
				if key, object := q.objects(); key != f.key || object != state.Object {
					t.Fatalf("controller request used an unrelated Deployment: %+v", q)
				}
				publication := workloadFactPublication{RequestSHA256: q.digest()}
				if q.Collection == nil {
					physicalReads++
					publication.State = &state
				} else {
					materialReads++
					if q.Collection.MaterialDigest != digest || q.Collection.ServiceAccountUID != kubeobserve.UID(selector.ServiceAccountUID) {
						t.Fatal("controller received material outside the approved Deployment and digest")
					}
					publication.Collection = &workloadCollectionResult{MaterialMatches: &materialMatches}
				}
				if unavailable {
					return nil, http.StatusServiceUnavailable, nil
				}
				reply, err := json.Marshal(publication)
				return reply, http.StatusOK, err
			}},
	}
	preparation, err := f.profiles.resolve(t.Context(), f.selector)
	if err != nil {
		t.Fatal(err)
	}
	identity := kubeobserve.ProfileIdentityQuery{ClusterID: selector.ClusterID, AccountID: selector.AccountID,
		ApplicationID: selector.ApplicationID, NamespaceUID: kubeobserve.UID(selector.NamespaceUID), ServiceAccountUID: kubeobserve.UID(selector.ServiceAccountUID)}
	foreign := identity
	foreign.ServiceAccountUID = foreign.NamespaceUID
	if err := preparation.PreparationIdentity.Check(t.Context(), foreign); !errors.Is(err, kubeobserve.ErrProfileIdentityMismatch) || physicalReads != 0 {
		t.Fatalf("foreign identity reached the controller: %v", err)
	}
	if err := preparation.PreparationIdentity.Check(t.Context(), identity); err != nil || physicalReads != 1 {
		t.Fatalf("controller did not confirm the preparation identity: %v", err)
	}
	state.ServiceAccountUID = "replacement-service-account"
	if err := preparation.PreparationIdentity.Check(t.Context(), identity); !errors.Is(err, kubeobserve.ErrProfileIdentityMismatch) || physicalReads != 2 {
		t.Fatalf("replacement ServiceAccount accepted: %v", err)
	}
	state.ServiceAccountUID = selector.ServiceAccountUID
	profile, err := f.profiles.resolve(t.Context(), selector)
	if err != nil {
		t.Fatal(err)
	}
	var approved *effectreadback.WorkloadPlan
	err = profile.Launch.ObserveActiveLaunch(t.Context(), f.key, selector.ComponentID, selector.ProfileID,
		func(_ context.Context, _ *ioriv1.ControllerTarget, plan *effectreadback.WorkloadPlan) error {
			approved = plan
			return nil
		})
	if err != nil || approved == nil {
		t.Fatalf("pending or unavailable launch approval: %v", err)
	}
	reads := slices.Clone(f.reads)
	material, err := profile.Material.ReadApprovedDeliveryMaterial(t.Context(), identity, approved)
	if err != nil || materialReads != 1 || !bytes.Equal(material.Config, config) || !bytes.Equal(material.OwnerCA, ca) || !slices.Equal(f.reads, reads) {
		t.Fatalf("expected exact locally reconstructed material from the approved snapshot: %v", err)
	}
	other := *approved
	other.Scope.SpecRevision++
	if _, err := profile.Material.ReadApprovedDeliveryMaterial(t.Context(), identity, &other); !errors.Is(err, kubeobserve.ErrProfileIdentityMismatch) || materialReads != 1 {
		t.Fatalf("foreign revision reached the controller: %v", err)
	}
	other = *approved
	newDelivery := *other.DirectDelivery
	newDelivery.ConfigMap = "another-config-map"
	other.DirectDelivery = &newDelivery
	if _, err := profile.Material.ReadApprovedDeliveryMaterial(t.Context(), identity, &other); !errors.Is(err, kubeobserve.ErrProfileIdentityMismatch) || materialReads != 1 {
		t.Fatalf("caller-selected ConfigMap reached the controller: %v", err)
	}
	materialMatches = false
	if _, err := profile.Material.ReadApprovedDeliveryMaterial(t.Context(), identity, approved); !errors.Is(err, kubeobserve.ErrProfileIdentityMismatch) || materialReads != 2 {
		t.Fatalf("controller mismatch was not propagated: %v", err)
	}
	unavailable = true
	if _, err := profile.Material.ReadApprovedDeliveryMaterial(t.Context(), identity, approved); !errors.Is(err, dborderowner.ErrUnavailable) || materialReads != 3 {
		t.Fatalf("controller unavailability was not propagated: %v", err)
	}
	if err := preparation.PreparationIdentity.Check(t.Context(), identity); !errors.Is(err, dborderowner.ErrUnavailable) || physicalReads != 3 {
		t.Fatalf("preparation unavailability was not propagated: %v", err)
	}
}

type databaseMetadataProfileFixture struct {
	profiles          databaseMetadataWorkloadProfiles
	selector          workloaddelivery.Scope
	key               workloadfence.Key
	selection         effectreadback.WorkloadProfileQuery
	target            *ioriv1.ControllerTarget
	targetError       error
	fence             effectreadback.WorkloadFenceObservation
	fenceError        error
	plan              *effectreadback.ApprovedWorkloadPlan
	materialMatch     bool
	replaceDeployment bool
	rotateEnrollment  bool
	reads             []string
}

func newDatabaseMetadataProfileFixture(t *testing.T) *databaseMetadataProfileFixture {
	t.Helper()
	installed := workloadFactFixture().Scope
	scope := metadataDispatchScope("acc00000000000000001")
	scope.InstallationID = installed.Installation
	selector := metadataDispatchWorkload(scope).Query.Scope
	selector.ClusterID = installed.Cluster
	selector.LaunchPlanDigest = ""
	selector.ServiceAccountUID = "00000000-0000-4000-8000-000000000002"
	key := workloadfence.Key{InstallationID: scope.InstallationID, OwnerID: installed.Target, TargetID: installed.Target, Address: scope.Address}
	slot := store.FenceTarget{Kind: "workloads", TargetID: key.TargetID}
	_, digest, ok := store.CanonicalFenceTargets([]store.FenceTarget{slot})
	if !ok {
		t.Fatal("invalid target inventory")
	}
	address := scope.Address
	f := &databaseMetadataProfileFixture{
		selector: selector, key: key,
		selection: effectreadback.WorkloadProfileQuery{
			InstallationID: scope.InstallationID, ComponentID: selector.ComponentID, ProfileID: selector.ProfileID, Target: slot,
			Scope: statusevidence.Scope{Address: address, AssignmentGeneration: 1, SpecRevision: 1, ProtectedTargetsDigest: digest},
		},
		target: &ioriv1.ControllerTarget{
			Target: &ioriv1.ControllerTargetSummary{
				Address: &ioriv1.EnvironmentAddress{AccountId: address.AccountID, ProjectId: address.ProjectID,
					ApplicationId: address.ApplicationID, EnvironmentId: address.EnvironmentID},
				Mode: "active", Generation: 1, Revision: proto.Int64(1),
			},
			PlanState: "usable", Current: &ioriv1.SpecSnapshot{Revision: 1, SpecDigest: selector.ProfileDigest, Spec: &ioriv1.ApplicationSpec{}},
			ProtectedTargets: []*ioriv1.FenceTarget{{Kind: slot.Kind, TargetId: slot.TargetID}}, ProtectedTargetsDigest: digest,
			LiveWorkloadIdentity: &ioriv1.LiveWorkloadIdentity{
				ClusterId: selector.ClusterID, Audience: "urn:iori:vault:workload", ServiceAccountId: "sva00000000000000001",
				ClientId: "soc00000000000000001", ExpiresAt: timestamppb.New(time.Now().Add(time.Minute)),
			},
		},
		fence: effectreadback.WorkloadFenceObservation{
			InventoryDigest: digest,
			WorkloadIdentity: workloadfence.WorkloadIdentity{ClusterID: selector.ClusterID, NamespaceUID: selector.NamespaceUID,
				ServiceAccountUID: selector.ServiceAccountUID, DeploymentUID: "00000000-0000-4000-8000-000000000003"},
		},
	}
	f.profiles = databaseMetadataWorkloadProfiles{
		installation: key.InstallationID, cluster: selector.ClusterID, vaultNamespace: selector.VaultNamespace,
		profile: dbordereffect.DatabaseComponentProfile{
			OwnerID: key.OwnerID, TargetID: key.TargetID, ComponentID: selector.ComponentID, ProfileID: selector.ProfileID,
			ProfileDigest: selector.ProfileDigest, VaultAudience: f.target.LiveWorkloadIdentity.Audience,
			FederationAudience: "https://kaname.example",
		},
		controller: &nativeWorkloadObservation{workloadFacts: &workloadObservationClient{scope: installed}},
		readTarget: func(_ context.Context, got dborderowner.Scope) (*ioriv1.ControllerTarget, error) {
			f.reads = append(f.reads, "target")
			if got != scope {
				t.Fatalf("target got foreign scope: %+v", got)
			}
			return proto.CloneOf(f.target), f.targetError
		},
		fence: databaseMetadataTestFence(func(_ context.Context, q effectreadback.WorkloadFenceQuery) (effectreadback.WorkloadFenceObservation, error) {
			f.reads = append(f.reads, "fence")
			if q != (effectreadback.WorkloadFenceQuery{InstallationID: key.InstallationID, Scope: f.selection.Scope, Target: slot}) {
				t.Fatalf("fence got foreign scope: %+v", q)
			}
			fence := f.fence
			if f.replaceDeployment && slices.Contains(f.reads, "material") {
				fence.WorkloadIdentity.DeploymentUID = "00000000-0000-4000-8000-000000000004"
			}
			return fence, f.fenceError
		}),
		plans: databaseMetadataTestPlan(func(_ context.Context, q effectreadback.WorkloadProfileQuery) (*effectreadback.ApprovedWorkloadPlan, error) {
			f.reads = append(f.reads, "plan")
			if q != f.selection {
				t.Fatalf("plan lookup got foreign scope: %+v", q)
			}
			return f.plan, nil
		}),
		verifyMaterial: func(got workloadfence.Key, component string, identity workloadfence.WorkloadIdentity,
			enrolled workloadPreparationSelection,
		) (effectreadback.WorkloadProfileVerifier, error) {
			live := f.target.GetLiveWorkloadIdentity()
			if got != key || component != selector.ComponentID || identity != f.fence.WorkloadIdentity ||
				enrolled.serviceAccountID != live.GetServiceAccountId() || enrolled.clientID != live.GetClientId() ||
				!enrolled.expiresAt.Equal(live.GetExpiresAt().AsTime()) {
				t.Fatal("material reader did not use live scoped identities")
			}
			return func(_ context.Context, _ *effectreadback.WorkloadPlan) (bool, error) {
				f.reads = append(f.reads, "material")
				return f.materialMatch, nil
			}, nil
		},
	}
	return f
}

func (f *databaseMetadataProfileFixture) workloadPlan(digest string) effectreadback.WorkloadPlan {
	p := f.profiles.profile
	return effectreadback.WorkloadPlan{
		Scope: f.selection.Scope, Target: f.selection.Target, ComponentID: p.ComponentID, ProfileID: p.ProfileID,
		ProfileDigest: p.ProfileDigest, ClusterID: f.selector.ClusterID, NamespaceUID: f.selector.NamespaceUID,
		ServiceAccountUID: f.selector.ServiceAccountUID, VaultAudience: p.VaultAudience, ACLDigest: p.ProfileDigest, LaunchPlanDigest: digest,
		Bindings: []statusevidence.Binding{{Kind: "database", ID: "order", Slot: "DATABASE_URL", Version: "initial"}},
		Render: []effectreadback.WorkloadRenderBinding{{Slot: "DATABASE_URL", EnvName: "DATABASE_URL", VaultDataPath: "database/data/workload",
			VaultKVVersion: 1, Key: "url", FileName: "database-url", DatabaseBindingDigest: p.ProfileDigest}},
		DirectDelivery: &effectreadback.DirectDeliveryPlan{ConfigMap: "delivery.config", MaterialDigest: p.ProfileDigest,
			SubjectTokenAudience: "urn:iori:workload", FederationTokenAudience: p.FederationAudience},
	}
}

func (f *databaseMetadataProfileFixture) approvePlan(t *testing.T, plan effectreadback.WorkloadPlan) {
	t.Helper()
	record, err := effectreadback.NewWorkloadPlanApproval(f.key.InstallationID, plan)
	if err != nil {
		t.Fatal(err)
	}
	record.ApprovedAt = time.Now().UTC()
	record.ReadAt = record.ApprovedAt
	f.plan = &record
}

type databaseMetadataTestFence func(context.Context, effectreadback.WorkloadFenceQuery) (effectreadback.WorkloadFenceObservation, error)

func (f databaseMetadataTestFence) ReadWorkloadFence(ctx context.Context, q effectreadback.WorkloadFenceQuery) (effectreadback.WorkloadFenceObservation, error) {
	return f(ctx, q)
}

type databaseMetadataTestPlan func(context.Context, effectreadback.WorkloadProfileQuery) (*effectreadback.ApprovedWorkloadPlan, error)

func (f databaseMetadataTestPlan) FindApprovedWorkloadPlan(ctx context.Context, q effectreadback.WorkloadProfileQuery) (*effectreadback.ApprovedWorkloadPlan, error) {
	return f(ctx, q)
}

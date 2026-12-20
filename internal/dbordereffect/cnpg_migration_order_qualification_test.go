// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestCNPGMigrationV3QualifiesFreezesAndReopensExactNativePlan(t *testing.T) {
	f := newCNPGQualifierFixtureWithTrust(t, true, true, true)
	pending, err := f.renderer.Draft(f.draft.Order)
	if err != nil || pending.ProfileDigest != f.draft.ProfileDigest || pending.MaterialTarget.DatabaseOwner != "postgres" {
		t.Fatalf("V3 did not derive an exact target: %v", err)
	}
	for i, object := range pending.Objects {
		if len(object.Object) != 0 || object.Target != f.draft.Objects[i].Target || pending.DraftDigests[i] != "" {
			t.Fatal("V3 produced a mutable draft before the independent certificate read")
		}
	}
	qualified, err := f.qualifier.Qualify(t.Context(), f.draft.Order)
	if err != nil || f.calls != cnpgResourceCount || qualified.State.Migration != f.draft.Migration ||
		qualified.Approval.Migration != f.draft.Migration {
		t.Fatalf("V3 qualification lost its independently read bootstrap pins: %v", err)
	}
	if err := f.installer.Install(t.Context(), qualified); err != nil {
		t.Fatal(err)
	}
	loaded, err := f.renderer.Load(t.Context(), f.draft.Order)
	if err != nil || loaded.Migration != f.draft.Migration || loaded.MaterialTarget.DatabaseOwner != "postgres" ||
		loaded.MaterialTarget.RuntimeRole != cnpgRuntimeUser {
		t.Fatalf("signed V3 plan changed the original runtime or bootstrap: %v", err)
	}
	observer := f.renderer.readMigration
	f.renderer.readMigration = func(ctx context.Context, profile CNPGOrderPlanProfile, order dborderowner.EffectOrder) (CNPGMigrationNativeObservation, error) {
		pins, err := observer(ctx, profile, order)
		pins.Broker.Secret.UID = uid(186)
		return pins, err
	}
	if err := f.installer.Install(t.Context(), qualified); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("installer accepted a replaced broker secret: %v", err)
	}
}

func TestCNPGExporterBindsMonitoringToTheSignedProfile(t *testing.T) {
	cfg, _, draft, key := cnpgOrderRuntimeHBAFixture(t)
	cfg.Profile.MigrationBootstrap = true
	previous, err := NewCNPGOrderPlanRenderer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	tls := draft.ServerTrust.TLSSecret
	frozen := testCNPGMigrationNativeObservation(t, cfg.Profile, draft.Order, tls, time.Now().UTC().Add(time.Hour))
	v3, err := previous.draftForEvidence(draft.Order, tls.UID, previous.profileDigest, frozen, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	cfg.Profile.ExporterTLS = true
	current, err := NewCNPGOrderPlanRenderer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	v4, err := current.draftForEvidence(draft.Order, tls.UID, current.profileDigest, frozen, time.Time{})
	if err != nil || v3.ProfileDigest == v4.ProfileDigest || v3.DraftDigests[cnpgClusterIndex] == v4.DraftDigests[cnpgClusterIndex] {
		t.Fatalf("exporter did not get its own signed identity: %v", err)
	}
	for _, original := range []CNPGOrderPlanDraft{v3, v4} {
		approval := cnpgOrderTestApproval(t, original)
		writeCNPGOrderTestApproval(t, cfg, original, approval, key)
		loaded, err := current.Load(t.Context(), original.Order)
		if err != nil || loaded.ProfileDigest != original.ProfileDigest || loaded.Migration != frozen {
			t.Fatalf("could not recover exact signed projection for %s: %v", original.ProfileDigest, err)
		}
		approval.ProfileDigest = v4.ProfileDigest
		if original.ProfileDigest == v4.ProfileDigest {
			approval.ProfileDigest = v3.ProfileDigest
		}
		writeCNPGOrderTestApproval(t, cfg, original, approval, key)
		if _, err := current.Load(t.Context(), original.Order); !errors.Is(err, dborderowner.ErrDenied) {
			t.Fatalf("accepted swapped monitoring profile: %v", err)
		}
	}
	cfg.Profile.MigrationBootstrap = false
	cfg.Profile.RestrictRuntimeHBA = false
	if _, err := NewCNPGOrderPlanRenderer(cfg); !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatalf("exporter authorized without runtime restrictions: %v", err)
	}
}

func TestCNPGExporterKeepsV1AndV2ApprovedArtifacts(t *testing.T) {
	cfg, previous, draft, key := cnpgOrderRuntimeHBAFixture(t)
	original := cfg.Profile
	original.RestrictRuntimeHBA = false
	v1Digest, err := CNPGOrderPlanProfileDigest(original)
	if err != nil {
		t.Fatal(err)
	}
	v1, err := previous.draftForProfile(draft.Order, draft.ServerTrust.TLSSecret.UID, v1Digest)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Profile.MigrationBootstrap = true
	cfg.Profile.ExporterTLS = true
	renderer, err := NewCNPGOrderPlanRenderer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, archived := range []CNPGOrderPlanDraft{v1, draft} {
		writeCNPGOrderTestApproval(t, cfg, archived, cnpgOrderTestApproval(t, archived), key)
		loaded, err := renderer.Load(t.Context(), archived.Order)
		if err != nil || loaded.ProfileDigest != archived.ProfileDigest || loaded.MaterialTarget.DatabaseOwner != "app_migration" ||
			loaded.Migration != (CNPGMigrationNativeObservation{}) {
			t.Fatalf("exporter rewrote a historical profile: %v", err)
		}
	}
	// Current reads reject expired leaves. The frozen archive uses the exact
	// original Certificate and Secret lifetimes after an ordinary rotation.
	old := testCNPGMigrationNativeObservation(t, cfg.Profile, draft.Order, draft.ServerTrust.TLSSecret,
		time.Now().UTC().Add(-time.Hour))
	if _, err := DraftCNPGMigrationNativeObjects(cfg.Profile, draft.Order, old); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("expired client material qualified a new order: %v", err)
	}
	v3, err := renderer.draftForEvidence(draft.Order, draft.ServerTrust.TLSSecret.UID, renderer.profileDigest, old, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	approve := cnpgOrderTestApproval(t, v3)
	writeCNPGOrderTestApproval(t, cfg, v3, approve, key)
	if _, err := renderer.Load(t.Context(), draft.Order); err != nil {
		t.Fatalf("an archived exporter plan stopped decoding after certificate expiry: %v", err)
	}
	for _, tc := range []struct {
		which int
		edit  func(map[string]any)
	}{
		{cnpgClusterIndex, func(spec map[string]any) { spec["postgresql"].(map[string]any)["pg_ident"] = []any{"foreign role"} }},
		{cnpgClusterIndex, func(spec map[string]any) {
			spec["postgresql"].(map[string]any)["parameters"].(map[string]any)["ident_file"] = "/tmp/foreign"
		}},
		{cnpgClusterIndex, func(spec map[string]any) {
			delete(spec["monitoring"].(map[string]any), "tls")
		}},
		{cnpgClusterIndex, func(spec map[string]any) {
			spec["monitoring"].(map[string]any)["tls"] = map[string]bool{"enabled": false}
		}},
		{cnpgClusterIndex, func(spec map[string]any) {
			spec["monitoring"].(map[string]any)["disableDefaultQueries"] = true
		}},
		{cnpgClusterIndex, func(spec map[string]any) {
			spec["monitoring"].(map[string]any)["enablePodMonitor"] = true
		}},
		{cnpgClusterIndex, func(spec map[string]any) {
			spec["monitoring"].(map[string]any)["customQueriesSecret"] = []any{map[string]string{"name": "other", "key": "queries"}}
		}},
		{cnpgClusterIndex, func(spec map[string]any) {
			delete(spec["monitoring"].(map[string]any), "customQueriesConfigMap")
		}},
		{cnpgClusterIndex, func(spec map[string]any) {
			spec["monitoring"].(map[string]any)["customQueriesConfigMap"].([]any)[0].(map[string]any)["name"] = "other"
		}},
		{cnpgClusterIndex, func(spec map[string]any) {
			spec["monitoring"].(map[string]any)["customQueriesConfigMap"].([]any)[0].(map[string]any)["key"] = "other"
		}},
		{cnpgMigrationIndex, func(spec map[string]any) { spec["inherit"] = true }},
		{cnpgMigrationIndex, func(spec map[string]any) { spec["login"] = true }},
	} {
		changed := cnpgOrderTestApproval(t, v3)
		amendCNPGOrderTestBody(t, &changed, tc.which, func(body map[string]any) { tc.edit(body["spec"].(map[string]any)) })
		writeCNPGOrderTestApproval(t, cfg, v3, changed, key)
		if _, err := renderer.Load(t.Context(), draft.Order); !errors.Is(err, dborderowner.ErrDenied) {
			t.Fatalf("altered V3 native defaults passed signed-plan validation: %v", err)
		}
	}
}

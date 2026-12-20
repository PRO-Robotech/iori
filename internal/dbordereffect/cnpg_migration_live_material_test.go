// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestCNPGMigrationLivePrimaryMatchesFrozenDescriptor(t *testing.T) {
	f := newCNPGQualifierFixtureWithTrust(t, true, true, true)
	if err := f.installer.Ensure(t.Context(), f.draft.Order, f.qualifier.Qualify); err != nil {
		t.Fatal(err)
	}
	qualified, err := f.renderer.Load(t.Context(), f.draft.Order)
	if err != nil {
		t.Fatal(err)
	}
	profile := f.renderer.profile
	// A new installation must recover the signed pre-exporter primary too.
	profile.ExporterTLS = true
	db := CNPGMigrationDatabase{Order: f.draft.Order, Namespace: profile.Namespace}
	plan := dborderowner.FrozenEffectPlan{Plan: dborderowner.EffectPlan{Order: db.Order,
		Operations: append(qualified.Descriptors[:], fixtureBindingDescriptor(profile))}}
	plan.Digest, err = dborderowner.CanonicalEffectPlanDigest(plan.Plan)
	if err != nil {
		t.Fatal(err)
	}

	cluster := CNPGMaterialObject{Generation: 1}
	q := CNPGMaterialQuery{Namespace: profile.Namespace, Cluster: CNPGMaterialItem{Name: qualified.MaterialTarget.ClusterName},
		CASecret: profile.AccountCA.CASecret.Name, TLSSecret: qualified.ServerTrust.TLSSecret}
	for _, tc := range []struct {
		name  string
		alter func(map[string]any, *dborderowner.FrozenEffectPlan)
	}{
		{name: "active"},
		{name: "new exporter on a frozen legacy order", alter: func(live map[string]any, _ *dborderowner.FrozenEffectPlan) {
			live["spec"].(map[string]any)["monitoring"] = map[string]any{
				"disableDefaultQueries": false, "enablePodMonitor": false, "tls": map[string]any{"enabled": true},
				"customQueriesConfigMap": []any{map[string]any{"name": "cnpg-default-monitoring", "key": "queries"}},
			}
		}},
		{name: "borrowed frozen plan", alter: func(_ map[string]any, plan *dborderowner.FrozenEffectPlan) {
			plan.Plan.Operations[0].PlanDigest = domainDigest("other", []byte("plan"))
		}},
		{name: "replication status differs", alter: func(live map[string]any, _ *dborderowner.FrozenEffectPlan) {
			live["status"].(map[string]any)["certificates"].(map[string]any)["replicationTLSSecret"] = "unrelated"
		}},
		{name: "runtime auth changed after create", alter: func(live map[string]any, _ *dborderowner.FrozenEffectPlan) {
			live["spec"].(map[string]any)["postgresql"].(map[string]any)["pg_hba"] = []any{"host all all all reject"}
		}},
		{name: "new server annotation", alter: func(live map[string]any, _ *dborderowner.FrozenEffectPlan) {
			live["metadata"].(map[string]any)["annotations"].(map[string]any)[cnpgAccountServerTrustAnnotation] = "{}"
		}},
		{name: "no matching primary", alter: func(live map[string]any, _ *dborderowner.FrozenEffectPlan) {
			live["status"].(map[string]any)["currentPrimary"] = ""
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			live := jsonObject(qualified.Objects[cnpgClusterIndex].Object)
			live["status"] = map[string]any{
				"phase": "Cluster in healthy state", "currentPrimary": q.Cluster.Name + "-1",
				"conditions": []any{map[string]any{"type": "Ready", "status": "True", "reason": "ClusterIsReady", "observedGeneration": json.Number("1")}},
				"certificates": map[string]any{"serverCASecret": q.CASecret, "serverTLSSecret": q.TLSSecret.Name,
					"clientCASecret": q.CASecret, "replicationTLSSecret": qualified.Migration.Replication.Secret.Name},
			}
			current := plan
			current.Plan.Operations = append([]dborderowner.EffectDescriptor(nil), plan.Plan.Operations...)
			if tc.alter != nil {
				tc.alter(live, &current)
			}
			observed, err := verifyCNPGMigrationLiveCluster(profile, db, q, cluster, live, current)
			if tc.alter == nil {
				if err != nil || observed != qualified.Migration {
					t.Fatalf("current primary lost its frozen qualification: %v", err)
				}
			} else if !errors.Is(err, dborderowner.ErrDenied) {
				t.Fatalf("drift was accepted: %v", err)
			}
		})
	}
}

func fixtureBindingDescriptor(profile CNPGOrderPlanProfile) dborderowner.EffectDescriptor {
	return dborderowner.EffectDescriptor{Operation: dborderowner.CreateBinding, TargetDigest: domainDigest("target", nil),
		PlanDigest: domainDigest("plan", nil), Principal: profile.Writer.Username, PrincipalUID: profile.Writer.UID}
}

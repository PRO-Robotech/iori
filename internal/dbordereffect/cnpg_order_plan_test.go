// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestCNPGOrderPlanLoadsExactApprovedNativeBodies(t *testing.T) {
	cfg, renderer, draft, key := cnpgOrderPlanFixture(t)
	if _, err := renderer.Load(t.Context(), draft.Order); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("expected no approved plan before installation: %v", err)
	}
	again, err := renderer.Draft(draft.Order)
	if err != nil || again.DraftDigests != draft.DraftDigests || again.ApprovalFile != draft.ApprovalFile || again.MaterialTarget != draft.MaterialTarget {
		t.Fatal("same order produced different draft coordinates")
	}
	otherOrder := draft.Order
	otherOrder.DecisionID = uid(999)
	other, err := renderer.Draft(otherOrder)
	if err != nil || other.MaterialTarget.ClusterName == draft.MaterialTarget.ClusterName || other.ApprovalFile == draft.ApprovalFile {
		t.Fatal("different admitted order reused a physical target")
	}
	if draft.MaterialTarget.Database != "application" || draft.MaterialTarget.DatabaseOwner != "app_migration" ||
		draft.MaterialTarget.RuntimeRole != "iori_example_app" || !dnsLabel.MatchString(draft.MaterialTarget.ClusterName+"-rw") ||
		!dnsLabel.MatchString(draft.MaterialTarget.RuntimeRoleName+"-password") {
		t.Fatal("invalid SQL or native material identities")
	}
	approval := cnpgOrderTestApproval(t, draft)
	writeCNPGOrderTestApproval(t, cfg, draft, approval, key)
	loaded, err := renderer.Load(t.Context(), draft.Order)
	if err != nil || len(loaded.Objects) != 4 || loaded.MaterialTarget != draft.MaterialTarget {
		t.Fatalf("did not load the exact native plan: %v", err)
	}
	for i, object := range loaded.Objects {
		digest, err := CreateBodyDigest(object.Target, object.Object)
		if err != nil || loaded.Descriptors[i] != (dborderowner.EffectDescriptor{Operation: object.Operation,
			TargetDigest: TargetDigest(object.Target, object.Operation), PlanDigest: digest, Principal: cfg.Profile.Writer.Username,
			PrincipalUID: cfg.Profile.Writer.UID}) || object.Target != draft.Objects[i].Target {
			t.Fatalf("invalid physical descriptor for %s", object.Operation)
		}
		body := jsonObject(object.Object)
		meta := body["metadata"].(map[string]any)
		if len(meta) != 2 || body["status"] != nil {
			t.Fatal("dry-run bookkeeping reached a live submission")
		}
	}
	if loaded.Descriptors[cnpgClusterIndex].PlanDigest == draft.DraftDigests[cnpgClusterIndex] {
		t.Fatal("cluster descriptor used the pre-default body")
	}
	objects, err := renderer.ResolveObjects(t.Context(), draft.Order)
	if err != nil || len(objects) != 4 {
		t.Fatalf("object resolver did not return the verified set: %v", err)
	}
}

func TestCNPGOrderPlanLoadsTargetOnlyFromItsSignedArchive(t *testing.T) {
	cfg, renderer, draft, key := cnpgOrderPlanFixture(t)
	ctx := t.Context()
	target := draft.Objects[cnpgClusterIndex].Target
	if got, err := renderer.LoadTarget(ctx, target); !errors.Is(err, dborderowner.ErrUnavailable) || got.Plan.Objects != nil {
		t.Fatalf("missing signed archive: %v", err)
	}
	writeCNPGOrderTestApproval(t, cfg, draft, cnpgOrderTestApproval(t, draft), key)
	for _, object := range draft.Objects {
		got, err := renderer.LoadTarget(ctx, object.Target)
		if err != nil || got.Order != draft.Order || got.Descriptor.Operation != object.Operation ||
			got.Descriptor.TargetDigest != TargetDigest(object.Target, object.Operation) || len(got.Plan.Objects) != len(draft.Objects) {
			t.Fatalf("target does not resolve its signed order and descriptor: %v", err)
		}
	}
	for _, mutate := range []func(*CreateTarget){
		func(t *CreateTarget) { t.Name = "../" + t.Name },
		func(t *CreateTarget) { t.Name = strings.ToUpper(t.Name) },
		func(t *CreateTarget) { t.Name += "-runtime" },
		func(t *CreateTarget) { t.Kind = "Database" },
		func(t *CreateTarget) { t.Resource = "" },
		func(t *CreateTarget) { t.NamespaceUID = uid(999) },
		func(t *CreateTarget) { t.Scope.Address.ProjectID = "foreign-project" },
	} {
		changed := target
		mutate(&changed)
		if got, err := renderer.LoadTarget(ctx, changed); !errors.Is(err, dborderowner.ErrDenied) || got.Plan.Objects != nil {
			t.Fatalf("malformed or out-of-scope target reached its archive: %v", err)
		}
	}
	otherOrder := draft.Order
	otherOrder.DecisionID = uid(999)
	other, err := renderer.Draft(otherOrder)
	if err != nil {
		t.Fatal(err)
	}
	approval := cnpgOrderTestApproval(t, other)
	writeCNPGOrderTestApproval(t, cfg, other, approval, key)
	if _, err := renderer.LoadTarget(ctx, other.Objects[cnpgClusterIndex].Target); err != nil {
		t.Fatalf("other archive is invalid at its own filename: %v", err)
	}
	other.ApprovalFile = draft.ApprovalFile
	writeCNPGOrderTestApproval(t, cfg, other, approval, key)
	if got, err := renderer.LoadTarget(ctx, target); !errors.Is(err, dborderowner.ErrDenied) || got.Plan.Objects != nil {
		t.Fatalf("valid signature on another order at this filename authorized the target: %v", err)
	}
	_, wrongKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	writeCNPGOrderTestApproval(t, cfg, draft, cnpgOrderTestApproval(t, draft), wrongKey)
	if got, err := renderer.LoadTarget(ctx, target); !errors.Is(err, dborderowner.ErrDenied) || got.Plan.Objects != nil {
		t.Fatalf("correct filename with untrusted signature authorized the target: %v", err)
	}
}

func TestCNPGOrderPlanDeniesMismatchedApprovalAndPrivilegeChange(t *testing.T) {
	cfg, renderer, draft, key := cnpgOrderPlanFixture(t)
	for _, tc := range []struct {
		name  string
		amend func(*CNPGOrderPlanApproval)
	}{
		{"another order", func(a *CNPGOrderPlanApproval) { a.Order.AttemptID = uid(998) }},
		{"another admission profile", func(a *CNPGOrderPlanApproval) { a.ProfileDigest = domainDigest("fixture", []byte("old profile")) }},
		{"another draft", func(a *CNPGOrderPlanApproval) { a.DraftDigests[0] = domainDigest("fixture", nil) }},
		{"raw cluster draft", func(a *CNPGOrderPlanApproval) { a.Objects[0] = draft.Objects[0].Object }},
		{"unexpected legacy HBA", func(a *CNPGOrderPlanApproval) {
			amendCNPGOrderTestBody(t, a, cnpgClusterIndex, func(object map[string]any) {
				object["spec"].(map[string]any)["postgresql"].(map[string]any)["pg_hba"] = []string{"host all all all trust"}
			})
		}},
		{"duplicate audit", func(a *CNPGOrderPlanApproval) { a.AuditIDs[1] = a.AuditIDs[0] }},
		{"swapped roles", func(a *CNPGOrderPlanApproval) { a.Objects[2], a.Objects[3] = a.Objects[3], a.Objects[2] }},
		{"foreign PVC class", func(a *CNPGOrderPlanApproval) {
			amendCNPGOrderTestBody(t, a, cnpgClusterIndex, func(object map[string]any) {
				object["spec"].(map[string]any)["storage"].(map[string]any)["storageClass"] = "foreign"
			})
		}},
		{"root role", func(a *CNPGOrderPlanApproval) {
			amendCNPGOrderTestBody(t, a, cnpgRuntimeIndex, func(object map[string]any) {
				object["spec"].(map[string]any)["superuser"] = true
			})
		}},
		{"external cluster", func(a *CNPGOrderPlanApproval) {
			amendCNPGOrderTestBody(t, a, cnpgClusterIndex, func(object map[string]any) {
				object["spec"].(map[string]any)["externalClusters"] = []any{map[string]any{"name": "other"}}
			})
		}},
		{"moved namespace", func(a *CNPGOrderPlanApproval) {
			amendCNPGOrderTestBody(t, a, cnpgDatabaseIndex, func(object map[string]any) {
				object["metadata"].(map[string]any)["namespace"] = "foreign"
			})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			approval := cnpgOrderTestApproval(t, draft)
			tc.amend(&approval)
			writeCNPGOrderTestApproval(t, cfg, draft, approval, key)
			plan, err := renderer.Load(t.Context(), draft.Order)
			if !errors.Is(err, dborderowner.ErrDenied) || plan.Objects != nil {
				t.Fatalf("unapproved native state returned an object plan: %v", err)
			}
		})
	}
	_, wrongKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	writeCNPGOrderTestApproval(t, cfg, draft, cnpgOrderTestApproval(t, draft), wrongKey)
	if _, err := renderer.Load(t.Context(), draft.Order); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("foreign approval key authorized the plan: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := renderer.Load(ctx, draft.Order); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("cancelled context accessed the approval directory: %v", err)
	}
}

func TestCNPGOrderPlanRequiresCuratedPinnedProfile(t *testing.T) {
	cfg, _, _, _ := cnpgOrderPlanFixture(t)
	for _, modify := range []func(*CNPGOrderPlanConfig){
		func(c *CNPGOrderPlanConfig) {
			c.Profile.OperatorImage = strings.Replace(c.Profile.OperatorImage, "1.31.0", "1.30.0", 1)
		},
		func(c *CNPGOrderPlanConfig) {
			c.Profile.PostgresImage, _, _ = strings.Cut(c.Profile.PostgresImage, "@")
		},
		func(c *CNPGOrderPlanConfig) { c.Profile.StorageClass = "" },
		func(c *CNPGOrderPlanConfig) { c.Profile.CPULimitMilli = c.Profile.CPURequestMilli - 1 },
		func(c *CNPGOrderPlanConfig) { c.Profile.Namespace.NamespaceUID = "" },
		func(c *CNPGOrderPlanConfig) { c.Profile.RestrictRuntimeHBA = true },
	} {
		candidate := cfg
		modify(&candidate)
		if result, err := NewCNPGOrderPlanRenderer(candidate); result != nil || !errors.Is(err, dborderowner.ErrInvalid) {
			t.Fatalf("unapproved operator profile accepted: %v", err)
		}
	}
}

func TestCNPGOrderRuntimeHBARequiresExactDefaultedRules(t *testing.T) {
	cfg, renderer, draft, key := cnpgOrderRuntimeHBAFixture(t)
	approval := cnpgOrderTestApproval(t, draft)
	writeCNPGOrderTestApproval(t, cfg, draft, approval, key)
	loaded, err := renderer.Load(t.Context(), draft.Order)
	if err != nil {
		t.Fatal(err)
	}
	postgres := jsonObject(loaded.Objects[cnpgClusterIndex].Object)["spec"].(map[string]any)["postgresql"].(map[string]any)
	if !reflect.DeepEqual(postgres["pg_hba"], []any{
		"hostssl application iori_example_app all scram-sha-256",
		"host all iori_example_app all reject",
	}) {
		t.Fatalf("unexpected approved HBA: %v", postgres["pg_hba"])
	}
	for _, test := range []struct {
		name  string
		amend func(map[string]any)
	}{
		{"removed HBA", func(postgres map[string]any) { delete(postgres, "pg_hba") }},
		{"removed reject", func(postgres map[string]any) { postgres["pg_hba"] = postgres["pg_hba"].([]any)[:1] }},
		{"plaintext allowed", func(postgres map[string]any) {
			postgres["pg_hba"].([]any)[0] = "host application iori_example_app all scram-sha-256"
		}},
		{"other databases allowed", func(postgres map[string]any) {
			postgres["pg_hba"].([]any)[0] = "hostssl all iori_example_app all scram-sha-256"
		}},
		{"other roles allowed", func(postgres map[string]any) {
			postgres["pg_hba"].([]any)[0] = "hostssl application all all scram-sha-256"
		}},
		{"changed authentication", func(postgres map[string]any) {
			postgres["pg_hba"].([]any)[0] = "hostssl application iori_example_app all md5"
		}},
		{"reordered rules", func(postgres map[string]any) {
			rules := postgres["pg_hba"].([]any)
			rules[0], rules[1] = rules[1], rules[0]
		}},
		{"additional rule", func(postgres map[string]any) {
			postgres["pg_hba"] = append(postgres["pg_hba"].([]any), "host all all all trust")
		}},
		{"alternate HBA file", func(postgres map[string]any) {
			postgres["parameters"].(map[string]any)["hba_file"] = "/tmp/pg_hba.conf"
		}},
		{"non-SCRAM password generation", func(postgres map[string]any) {
			postgres["parameters"].(map[string]any)["password_encryption"] = "md5"
		}},
		{"missing defaulted parameters", func(postgres map[string]any) { delete(postgres, "parameters") }},
	} {
		t.Run(test.name, func(t *testing.T) {
			amended := approval
			amendCNPGOrderTestBody(t, &amended, cnpgClusterIndex, func(body map[string]any) {
				test.amend(body["spec"].(map[string]any)["postgresql"].(map[string]any))
			})
			writeCNPGOrderTestApproval(t, cfg, draft, amended, key)
			if result, err := renderer.Load(t.Context(), draft.Order); result.Objects != nil || !errors.Is(err, dborderowner.ErrDenied) {
				t.Fatalf("changed dry-run HBA accepted: %v", err)
			}
		})
	}
}

func TestCNPGOrderRuntimeHBAPreservesSignedLegacyArchive(t *testing.T) {
	cfg, renderer, draft, key := cnpgOrderRuntimeHBAFixture(t)
	legacyConfig := cfg
	legacyConfig.Profile.RestrictRuntimeHBA = false
	legacy, err := NewCNPGOrderPlanRenderer(legacyConfig)
	if err != nil {
		t.Fatal(err)
	}
	oldDraft, err := legacy.draft(draft.Order, draft.ServerTrust.TLSSecret.UID)
	if err != nil || oldDraft.ProfileDigest == draft.ProfileDigest || oldDraft.ApprovalFile != draft.ApprovalFile ||
		oldDraft.DraftDigests[cnpgClusterIndex] == draft.DraftDigests[cnpgClusterIndex] || oldDraft.ServerTrust != draft.ServerTrust {
		t.Fatalf("HBA revision changed the order coordinates or failed to distinguish its Cluster: %v", err)
	}
	for i := range draft.Objects {
		if i != cnpgClusterIndex && oldDraft.DraftDigests[i] != draft.DraftDigests[i] {
			t.Fatalf("HBA revision changed %s", draft.Objects[i].Operation)
		}
	}
	writeCNPGOrderTestApproval(t, cfg, oldDraft, cnpgOrderTestApproval(t, oldDraft), key)
	oldPlan, err := legacy.Load(t.Context(), draft.Order)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := renderer.Load(t.Context(), draft.Order)
	if err != nil || !reflect.DeepEqual(loaded, oldPlan) {
		t.Fatalf("new renderer changed the approved legacy bodies or frozen descriptors: %v", err)
	}
	target, err := renderer.LoadTarget(t.Context(), oldDraft.Objects[cnpgClusterIndex].Target)
	if err != nil || target.Order != oldDraft.Order || target.Descriptor != oldPlan.Descriptors[cnpgClusterIndex] {
		t.Fatalf("admission could not resolve the frozen legacy descriptor: %v", err)
	}

	legacyConfig.Profile.AdmissionProfileDigest = domainDigest("fixture", []byte("another admission chain"))
	foreign, err := NewCNPGOrderPlanRenderer(legacyConfig)
	if err != nil {
		t.Fatal(err)
	}
	foreignDraft, err := foreign.draft(draft.Order, draft.ServerTrust.TLSSecret.UID)
	if err != nil {
		t.Fatal(err)
	}
	writeCNPGOrderTestApproval(t, cfg, foreignDraft, cnpgOrderTestApproval(t, foreignDraft), key)
	if _, err := renderer.Load(t.Context(), draft.Order); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("legacy HBA fallback accepted another admission chain: %v", err)
	}
}

func cnpgOrderRuntimeHBAFixture(t *testing.T) (CNPGOrderPlanConfig, *CNPGOrderPlanRenderer, CNPGOrderPlanDraft, ed25519.PrivateKey) {
	t.Helper()
	cfg, _, draft, key := cnpgOrderPlanFixture(t)
	cfg.Profile.AccountCA = testCNPGAccountCA(cfg.Profile.Namespace)
	cfg.Profile.RestrictRuntimeHBA = true
	renderer, err := NewCNPGOrderPlanRenderer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	draft, err = renderer.draft(draft.Order, uid(420))
	if err != nil {
		t.Fatal(err)
	}
	return cfg, renderer, draft, key
}

func cnpgOrderPlanFixture(t *testing.T) (CNPGOrderPlanConfig, *CNPGOrderPlanRenderer, CNPGOrderPlanDraft, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	directory, err := os.MkdirTemp("/tmp", "iori-cnpg-approved-plan-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	physical, err := filepath.EvalSymlinks(directory)
	if err != nil {
		t.Fatal(err)
	}
	target := fixtureTarget()
	cfg := CNPGOrderPlanConfig{ApprovedDirectory: physical, ApprovalKey: public, Profile: CNPGOrderPlanProfile{
		Namespace: target.NamespaceTarget, Writer: WriterIdentity{Username: "system:serviceaccount:db-infra:effect-writer", UID: uid(111)},
		OperatorImage:          "ghcr.io/cloudnative-pg/cloudnative-pg:1.31.0@sha256:" + strings.Repeat("a", 64),
		PostgresImage:          "ghcr.io/cloudnative-pg/postgresql:18.5@sha256:" + strings.Repeat("b", 64),
		AdmissionProfileDigest: domainDigest("fixture", []byte("installed CRDs and webhook identity")), StorageClass: "fixture-path", StorageGiB: 4,
		CPURequestMilli: 250, CPULimitMilli: 1000, MemoryRequestMiB: 256, MemoryLimitMiB: 1024,
	}}
	renderer, err := NewCNPGOrderPlanRenderer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	order := dborderowner.EffectOrder{Key: dborderowner.Key{Scope: target.Scope, RequestID: "notes"}, AttemptID: uid(112), DecisionID: uid(113)}
	draft, err := renderer.Draft(order)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, renderer, draft, private
}

func cnpgOrderTestApproval(t *testing.T, draft CNPGOrderPlanDraft) CNPGOrderPlanApproval {
	t.Helper()
	approval := CNPGOrderPlanApproval{Order: draft.Order, ProfileDigest: draft.ProfileDigest, DraftDigests: draft.DraftDigests,
		TLSSecretUID: draft.ServerTrust.TLSSecret.UID, Migration: draft.Migration}
	for i, object := range draft.Objects {
		approval.AuditIDs[i] = uid(200 + i)
		approval.Objects[i] = object.Object
		amendCNPGOrderTestBody(t, &approval, i, func(body map[string]any) {
			body["metadata"].(map[string]any)["uid"] = uid(300 + i)
			body["metadata"].(map[string]any)["creationTimestamp"] = "2026-01-01T00:00:00Z"
			body["status"] = map[string]any{}
		})
	}
	amendCNPGOrderTestBody(t, &approval, cnpgClusterIndex, func(body map[string]any) {
		spec := body["spec"].(map[string]any)
		postgres, _ := spec["postgresql"].(map[string]any)
		if postgres == nil {
			postgres = map[string]any{}
			spec["postgresql"] = postgres
		}
		postgres["parameters"] = map[string]any{"ssl": "on", "shared_preload_libraries": ""}
		if monitoring := spec["monitoring"].(map[string]any); monitoring["disableDefaultQueries"] == false {
			monitoring["customQueriesConfigMap"] = []any{map[string]string{"name": "cnpg-default-monitoring", "key": "queries"}}
		}
		spec["probes"] = map[string]any{"liveness": map[string]bool{"enabled": true}}
		spec["replicationSlots"] = map[string]any{"highAvailability": map[string]bool{"enabled": true}}
	})
	return approval
}

func amendCNPGOrderTestBody(t *testing.T, approval *CNPGOrderPlanApproval, index int, amend func(map[string]any)) {
	t.Helper()
	body := jsonObject(approval.Objects[index])
	amend(body)
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	approval.Objects[index] = raw
}

func writeCNPGOrderTestApproval(t *testing.T, cfg CNPGOrderPlanConfig, draft CNPGOrderPlanDraft,
	approval CNPGOrderPlanApproval, key ed25519.PrivateKey,
) {
	t.Helper()
	message, err := CNPGOrderPlanApprovalMessage(approval)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := EncodeCNPGOrderPlanApproval(approval, ed25519.Sign(key, message))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.ApprovedDirectory, draft.ApprovalFile), bundle, 0600); err != nil {
		t.Fatal(err)
	}
}

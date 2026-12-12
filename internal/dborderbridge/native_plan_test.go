// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func TestNativePlanResolvesSameApprovedOperations(t *testing.T) {
	cfg, draft := nativePlanFixture(t)
	ctx := context.Background()
	var lookupErr error
	var lookups int
	plan, err := NewNativePlan(cfg)
	if err != nil {
		t.Fatal(err)
	}
	current, err := plan.CurrentPlan(ctx, draft.Order)
	if err != nil || len(current.Operations) != 5 {
		t.Fatalf("current plan operations = %d, err = %v", len(current.Operations), err)
	}
	objects, err := plan.ResolveObjects(ctx, draft.Order)
	if err != nil || len(objects) != 4 || lookups != 0 {
		t.Fatalf("objects = %d, err = %v, WAL reads = %d", len(objects), err, lookups)
	}
	providerDigest, err := dborderowner.CanonicalEffectPlanDigest(current)
	if err != nil {
		t.Fatal(err)
	}
	frozen := dborderowner.FrozenEffectPlan{Plan: current, Digest: providerDigest, FrozenAt: time.Now()}
	resolve, err := plan.CreatePlanResolver(func(_ context.Context, order dborderowner.EffectOrder) (dborderowner.FrozenEffectPlan, error) {
		lookups++
		if order != draft.Order {
			t.Fatalf("looked up unverified order: %v", order)
		}
		return frozen, lookupErr
	})
	if err != nil {
		t.Fatal(err)
	}
	for i, object := range objects {
		descriptor := current.Operations[i]
		body, err := dbordereffect.CreateBodyDigest(object.Target, object.Object)
		if err != nil || body != descriptor.PlanDigest {
			t.Fatalf("object %d does not match approved body: %v", i, err)
		}
		created, err := resolve(ctx, object.Target, cfg.CNPG.Profile.Writer)
		if err != nil || created.Order != draft.Order || created.Operation != descriptor.Operation || created.PlanDigest != body ||
			created.TargetDigest != descriptor.TargetDigest || created.ProviderPlanDigest != providerDigest {
			t.Fatalf("operation %d did not resolve to the same plan: %v", i, err)
		}
	}
	binding, err := dbordereffect.NewOpenBaoBindingPlan(cfg.OpenBao, cfg.Registry.ExpectedBinding)
	if err != nil {
		t.Fatal(err)
	}
	bindingDescriptor, err := binding.Describe(draft.Order)
	if err != nil || bindingDescriptor.Operation != dborderowner.CreateBinding || current.Operations[4] != bindingDescriptor {
		t.Fatalf("initial binding descriptor mismatch: %v", err)
	}
	target := objects[0].Target
	writer := cfg.CNPG.Profile.Writer
	writer.UID = nativePlanUID(99)
	if _, err := resolve(ctx, target, writer); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("wrong writer: %v", err)
	}
	foreign := target
	foreign.NamespaceUID = nativePlanUID(99)
	if _, err := resolve(ctx, foreign, cfg.CNPG.Profile.Writer); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("wrong namespace epoch: %v", err)
	}
	if lookups != 4 {
		t.Fatalf("invalid writer or namespace reached the WAL reader: %d lookups", lookups)
	}
	foreign = target
	foreign.Name += "-other"
	if _, err := resolve(ctx, foreign, cfg.CNPG.Profile.Writer); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("unapproved object: %v", err)
	}
	if lookups != 4 {
		t.Fatalf("malformed target reached the WAL reader: %d lookups", lookups)
	}
	lookupErr = dborderowner.ErrNotFound
	if _, err := resolve(ctx, target, cfg.CNPG.Profile.Writer); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("missing frozen plan: %v", err)
	}
	lookupErr = dborderowner.ErrUnavailable
	if _, err := resolve(ctx, target, cfg.CNPG.Profile.Writer); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("unconfirmed WAL read: %v", err)
	}
	lookupErr = nil
	frozen.Plan.Order.DecisionID = nativePlanUID(99)
	if _, err := resolve(ctx, target, cfg.CNPG.Profile.Writer); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("wrong frozen decision: %v", err)
	}
	frozen.Plan.Order = draft.Order
	frozen.Plan.Operations[4].TargetDigest = "sha256:" + strings.Repeat("0", 64)
	frozen.Digest, err = dborderowner.CanonicalEffectPlanDigest(frozen.Plan)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := resolve(ctx, target, cfg.CNPG.Profile.Writer); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("unrelated frozen OpenBao target: %v", err)
	}
	if _, err := plan.CreatePlanResolver(nil); !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatalf("missing WAL reader: %v", err)
	}
	cfg.OpenBao.VaultPathPrefix += "-other"
	if _, err := NewNativePlan(cfg); !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatalf("crossed binding enrollment: %v", err)
	}
}

func TestNativePlanMaterialRequiresExactWALConfirmedPlan(t *testing.T) {
	cfg, draft := nativePlanFixture(t)
	ctx := context.Background()
	plan, err := NewNativePlan(cfg)
	if err != nil {
		t.Fatal(err)
	}
	current, err := plan.CurrentPlan(ctx, draft.Order)
	if err != nil {
		t.Fatal(err)
	}
	providerDigest, err := dborderowner.CanonicalEffectPlanDigest(current)
	if err != nil {
		t.Fatal(err)
	}
	frozen := dborderowner.FrozenEffectPlan{Plan: current, Digest: providerDigest, FrozenAt: time.Now()}
	journal, accepted := nativePlanMaterialJournal(cfg, &frozen)
	read, err := plan.MaterialReader(journal)
	if err != nil {
		t.Fatal(err)
	}
	material, err := read(ctx, draft.Order)
	if err != nil || material.Target != draft.MaterialTarget || material.ProviderPlanDigest != providerDigest ||
		material.Pin.Resources != *accepted.Resources || material.Pin.AttemptID != draft.Order.AttemptID {
		t.Fatalf("material differs from approved and pinned resources: %v", err)
	}
	accepted.Accepted.DecisionID = nativePlanUID(99)
	if _, err := read(ctx, draft.Order); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("wrong accepted decision: %v", err)
	}
	accepted.Accepted.DecisionID = draft.Order.DecisionID
	accepted.Resources.NamespaceUID = nativePlanUID(99)
	if _, err := read(ctx, draft.Order); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("wrong pinned namespace: %v", err)
	}
	accepted.Resources.NamespaceUID = cfg.Registry.NamespaceUID
	frozen.Plan.Operations[4].TargetDigest = "sha256:" + strings.Repeat("0", 64)
	frozen.Digest, err = dborderowner.CanonicalEffectPlanDigest(frozen.Plan)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := read(ctx, draft.Order); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("changed KV target inside an otherwise valid frozen plan: %v", err)
	}
}

func TestNativePlanMaterialPinsAccountServerTrust(t *testing.T) {
	ctx := context.Background()
	cfg, order, key := nativePlanFixtureConfig(t)
	cfg.CNPG.Profile.AccountCA = dbordereffect.CNPGAccountCAEnrollment{
		AccountID:     order.Key.Scope.Address.AccountID,
		RootDERSHA256: "sha256:" + strings.Repeat("d", 64),
		CASecret:      dbordereffect.CNPGMaterialItem{Name: "account-root", UID: nativePlanUID(61)},
		CASecretWriter: dbordereffect.WriterIdentity{
			Username: "system:serviceaccount:db-infra:ca-writer", UID: nativePlanUID(62),
		},
		TLSSecretWriter: dbordereffect.WriterIdentity{
			Username: "system:serviceaccount:db-infra:tls-writer", UID: nativePlanUID(63),
		},
	}
	tlsSecretUID := nativePlanUID(64)
	draft := writeNativePlanApproval(t, cfg, order, key, tlsSecretUID)
	plan, err := NewNativePlan(cfg)
	if err != nil {
		t.Fatal(err)
	}
	current, err := plan.CurrentPlan(ctx, order)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := dborderowner.CanonicalEffectPlanDigest(current)
	if err != nil {
		t.Fatal(err)
	}
	frozen := dborderowner.FrozenEffectPlan{Plan: current, Digest: digest, FrozenAt: time.Now()}
	journal, accepted := nativePlanMaterialJournal(cfg, &frozen)
	read, err := plan.MaterialReader(journal)
	if err != nil {
		t.Fatal(err)
	}
	target := draft.MaterialTarget
	target.ServerTrust = dbordereffect.CNPGAccountServerTrust{
		CNPGAccountCAEnrollment: cfg.CNPG.Profile.AccountCA,
		ServerDNS:               target.ClusterName + "-rw.db-infra.svc",
		TLSSecret:               dbordereffect.CNPGMaterialItem{Name: target.ClusterName + "-server-tls", UID: tlsSecretUID},
	}
	want := dbordereffect.CNPGMaterialOrder{Accepted: accepted.Accepted, Target: target, ProviderPlanDigest: digest,
		Pin: dborderowner.ResourceAttestation{Key: order.Key, AttemptID: order.AttemptID, Resources: *accepted.Resources}}
	if material, err := read(ctx, order); err != nil || material != want {
		t.Fatalf("resolved material = %+v, err = %v, want %+v", material, err, want)
	}

	newRoot := cfg
	newRoot.CNPG.Profile.AccountCA.RootDERSHA256 = "sha256:" + strings.Repeat("e", 64)
	for _, change := range []struct {
		name         string
		config       NativePlanConfig
		tlsSecretUID string
	}{
		{name: "account root replacement", config: newRoot, tlsSecretUID: tlsSecretUID},
		{name: "TLS Secret replacement", config: cfg, tlsSecretUID: nativePlanUID(65)},
	} {
		t.Run(change.name, func(t *testing.T) {
			writeNativePlanApproval(t, change.config, order, key, change.tlsSecretUID)
			replacement, err := NewNativePlan(change.config)
			if err != nil {
				t.Fatal(err)
			}
			current, err := replacement.CurrentPlan(ctx, order)
			if err != nil {
				t.Fatalf("replacement approval could not load: %v", err)
			}
			digest, err := dborderowner.CanonicalEffectPlanDigest(current)
			if err != nil || digest == frozen.Digest {
				t.Fatalf("replacement plan digest = %q, previous = %q, err = %v", digest, frozen.Digest, err)
			}
			read, err := replacement.MaterialReader(journal)
			if err != nil {
				t.Fatal(err)
			}
			if material, err := read(ctx, order); !errors.Is(err, dborderowner.ErrDenied) || material != (dbordereffect.CNPGMaterialOrder{}) {
				t.Fatalf("replacement against original frozen plan returned material %+v, err = %v", material, err)
			}
		})
	}
}

func nativePlanMaterialJournal(cfg NativePlanConfig, frozen *dborderowner.FrozenEffectPlan) (NativePlanJournal, *dborderowner.Order) {
	order := frozen.Plan.Order
	accepted := &dborderowner.Order{
		Accepted: dborderowner.AcceptedOrder{Admission: dborderowner.Admission{Key: order.Key, AttemptID: order.AttemptID,
			DecisionID: order.DecisionID, Class: spec.DatabaseClassPostgresSmall}, AcceptedAt: frozen.FrozenAt, EvidenceDigest: frozen.Digest},
		Resources: &dborderowner.Resources{ClusterID: cfg.Registry.ClusterID, NamespaceUID: cfg.Registry.NamespaceUID,
			DatabaseClusterUID: nativePlanUID(31), DatabaseUID: nativePlanUID(32), RuntimeRoleUID: nativePlanUID(33)},
		ResourceEvidenceDigest: frozen.Digest,
	}
	return NativePlanJournal{
		ReadOrder: func(_ context.Context, key dborderowner.Key) (dborderowner.Order, error) {
			if key != order.Key {
				return dborderowner.Order{}, dborderowner.ErrDenied
			}
			return *accepted, nil
		},
		ReadFrozenPlan: func(_ context.Context, candidate dborderowner.EffectOrder) (dborderowner.FrozenEffectPlan, error) {
			if candidate != order {
				return dborderowner.FrozenEffectPlan{}, dborderowner.ErrDenied
			}
			return *frozen, nil
		},
	}, accepted
}

func nativePlanFixture(t *testing.T) (NativePlanConfig, dbordereffect.CNPGOrderPlanDraft) {
	t.Helper()
	cfg, order, key := nativePlanFixtureConfig(t)
	return cfg, writeNativePlanApproval(t, cfg, order, key, "")
}

func nativePlanFixtureConfig(t *testing.T) (NativePlanConfig, dborderowner.EffectOrder, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	directory, err := os.MkdirTemp("/tmp", "iori-native-plan-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	directory, err = filepath.EvalSymlinks(directory)
	if err != nil {
		t.Fatal(err)
	}
	scope := dborderowner.Scope{InstallationID: "installation", Address: store.Address{AccountID: "account", ProjectID: "project",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}}
	namespace := dbordereffect.NamespaceTarget{Scope: scope, ClusterID: "database-c1", Namespace: "db-infra", NamespaceUID: nativePlanUID(1)}
	vault := vaultkv.Endpoint{Origin: "https://bao.example", KVMount: "kv", AuthMode: vaultkv.AuthProtectedOAuth}
	cfg := NativePlanConfig{
		CNPG: dbordereffect.CNPGOrderPlanConfig{ApprovedDirectory: directory, ApprovalKey: public, Profile: dbordereffect.CNPGOrderPlanProfile{
			Namespace: namespace, Writer: dbordereffect.WriterIdentity{Username: "system:serviceaccount:db-infra:effect-writer", UID: nativePlanUID(2)},
			OperatorImage:          "ghcr.io/cloudnative-pg/cloudnative-pg:1.31.0@sha256:" + strings.Repeat("a", 64),
			PostgresImage:          "ghcr.io/cloudnative-pg/postgresql:18.5@sha256:" + strings.Repeat("b", 64),
			AdmissionProfileDigest: "sha256:" + strings.Repeat("c", 64), StorageClass: "fixture-path", StorageGiB: 4,
			CPURequestMilli: 250, CPULimitMilli: 1000, MemoryRequestMiB: 256, MemoryLimitMiB: 1024,
		}},
		OpenBao: dbordereffect.OpenBaoBindingPlanConfig{Scope: scope, Vault: vault, VaultPathPrefix: "kv/data/database/orders",
			FingerprintKeyID: "material-fingerprint", Identity: dbordereffect.OpenBaoBrokerIdentity{Principal: "database-broker", UID: nativePlanUID(3)}},
		Registry: dborderowner.Config{Scope: scope, ClusterID: namespace.ClusterID, NamespaceUID: namespace.NamespaceUID,
			Vault: vault, VaultPathPrefix: "kv/data/database/orders"},
	}
	order := dborderowner.EffectOrder{Key: dborderowner.Key{Scope: scope, RequestID: "notes"}, AttemptID: nativePlanUID(4), DecisionID: nativePlanUID(5)}
	return cfg, order, private
}

func writeNativePlanApproval(t *testing.T, cfg NativePlanConfig, order dborderowner.EffectOrder, private ed25519.PrivateKey, tlsSecretUID string) dbordereffect.CNPGOrderPlanDraft {
	t.Helper()
	renderer, err := dbordereffect.NewCNPGOrderPlanRenderer(cfg.CNPG)
	if err != nil {
		t.Fatal(err)
	}
	draft, err := renderer.Draft(order)
	if err != nil {
		t.Fatal(err)
	}
	approval := dbordereffect.CNPGOrderPlanApproval{Order: order, ProfileDigest: draft.ProfileDigest, DraftDigests: draft.DraftDigests,
		TLSSecretUID: tlsSecretUID}
	for i, object := range draft.Objects {
		approval.AuditIDs[i] = nativePlanUID(40 + i)
		approval.Objects[i] = object.Object
		if object.Operation != dborderowner.CreateCluster {
			continue
		}
		var body struct {
			APIVersion string         `json:"apiVersion"`
			Kind       string         `json:"kind"`
			Metadata   map[string]any `json:"metadata"`
			Spec       map[string]any `json:"spec"`
		}
		if err := json.Unmarshal(object.Object, &body); err != nil {
			t.Fatal(err)
		}
		if tlsSecretUID != "" {
			// Qualification adds the independently read TLS Secret UID before dry-run.
			trust := draft.ServerTrust
			trust.TLSSecret.UID = tlsSecretUID
			encoded, err := json.Marshal(trust)
			if err != nil {
				t.Fatal(err)
			}
			body.Metadata["annotations"] = map[string]string{"iori.pro-robotech.io/account-server-trust": string(encoded)}
			submitted, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			approval.DraftDigests[i], err = dbordereffect.CreateBodyDigest(object.Target, submitted)
			if err != nil {
				t.Fatal(err)
			}
		}
		body.Spec["postgresql"] = map[string]any{"parameters": map[string]string{"ssl": "on"}}
		body.Spec["probes"] = map[string]any{"liveness": map[string]bool{"enabled": true}}
		body.Spec["replicationSlots"] = map[string]any{"highAvailability": map[string]bool{"enabled": true}}
		approval.Objects[i], err = json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
	}
	message, err := dbordereffect.CNPGOrderPlanApprovalMessage(approval)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := dbordereffect.EncodeCNPGOrderPlanApproval(approval, ed25519.Sign(private, message))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.CNPG.ApprovedDirectory, draft.ApprovalFile), bundle, 0600); err != nil {
		t.Fatal(err)
	}
	return draft
}

func nativePlanUID(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }

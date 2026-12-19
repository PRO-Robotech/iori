//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	"slices"
	"testing"
	"time"
)

func TestDatabaseGuardUsesFederatedPrincipalForTheWholePlan(t *testing.T) {
	for _, tc := range []struct {
		name          string
		reads, checks int
	}{
		{"approved", 2, 2}, {"missing witness", 0, 0}, {"foreign launch", 0, 0}, {"expired", 0, 1},
		{"revoked", 2, 2}, {"replaced store", 2, 2}, {"partial", 2, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scope := metadataDispatchWorkload(metadataDispatchScope("acc00000000000000001")).Query.Scope
			approval := workloadgrant.Approval{Scope: scope, ServiceAccountID: "sva00000000000000001", ClientID: "soc00000000000000001"}
			child := metadataDispatchVault()
			child.Namespace = databaseidentity.OpenBaoNamespace(scope.InstallationID, scope.AccountID, scope.ProjectID, scope.ApplicationID, scope.EnvironmentID)
			pin := databaseidentity.OpenBaoEnrollment{Generation: "00000000-0000-4000-8000-000000000003", NamespaceID: "namespace-id", MountAccessor: "kv_order"}
			ref := workloaddelivery.Reference{Path: "database/data/bindings/order", Version: "1"}
			var facts []referencemeta.DatabaseWorkloadBinding
			var selectors []referencemeta.DatabaseWorkloadSelector
			var digests []string
			plan := &effectreadback.WorkloadPlan{}
			for _, sel := range []referencemeta.DatabaseWorkloadSelector{
				{Slot: "DATABASE_URL", SourceID: "order", Version: "initial", Key: "dsn"},
				{Slot: "DATABASE_CA", SourceID: "order", Version: "initial", Key: "ca"},
				{Slot: "OTHER_DATABASE", SourceID: "other-order", Version: "initial", Key: "dsn"},
			} {
				fact := referencemeta.DatabaseWorkloadBinding{Selector: sel, Vault: child, Enrollment: pin, Reference: ref, SourceRevision: "1", SourceDigest: foreignDatabaseProfileDigest}
				if sel.SourceID != "order" {
					fact.Reference.Path = "database/data/bindings/other-order"
				}
				digest, err := fact.BindingDigest()
				if err != nil {
					t.Fatal(err)
				}
				if fact.Reference == ref {
					digests = append(digests, digest)
				}
				selectors = append(selectors, sel)
				facts = append(facts, fact)
				plan.Bindings = append(plan.Bindings, statusevidence.Binding{Kind: "database", ID: sel.SourceID, Slot: sel.Slot, Version: sel.Version})
				plan.Render = append(plan.Render, effectreadback.WorkloadRenderBinding{Slot: sel.Slot, EnvName: sel.Slot, Key: sel.Key,
					VaultDataPath: fact.Reference.Path, VaultKVVersion: 1, FileName: sel.Slot, DatabaseBindingDigest: digest})
			}
			slices.Sort(digests)
			if tc.name == "missing witness" {
				digests = digests[:1]
			}
			var reads, checks int
			expires := time.Now().Add(2 * time.Second)
			if tc.name == "expired" {
				expires = time.Now().Add(-time.Second)
			}
			g := databaseGuard{primary: metadataDispatchVault(), mount: child.KVMount,
				plan: func(ctx context.Context, got workloadgrant.Approval) (*effectreadback.WorkloadPlan, error) {
					if got != approval {
						t.Fatal("principal changed before plan")
					}
					if tc.name == "foreign launch" {
						return nil, vaultkv.ErrUnavailable
					}
					return plan, nil
				},
				observe: func(ctx context.Context, q referencemeta.DatabaseWorkloadQuery) ([]referencemeta.DatabaseWorkloadBinding, time.Time, error) {
					checks++
					if q.Preparing() || q.Scope != scope || q.ServiceAccountID != approval.ServiceAccountID || q.ClientID != approval.ClientID ||
						!slices.Equal(q.Selectors, selectors) {
						t.Fatal("partial plan or incorrect principal")
					}
					if checks > 1 && tc.name == "revoked" {
						return nil, expires, nil
					}
					if checks > 1 && tc.name == "replaced store" {
						facts[2].Enrollment.NamespaceID = "another-namespace"
					}
					return facts, expires, nil
				},
				read: func(ctx context.Context, q dborderowner.OpenBaoDatabaseDataRead) (string, error) {
					reads++
					if q.Scope != scope || q.ServiceAccountID != approval.ServiceAccountID || q.ClientID != approval.ClientID ||
						q.EvidenceExpiresAt != expires || q.Binding.Reference != ref || !slices.Contains(digests, q.BindingDigest) {
						t.Fatal("read outside selected order")
					}
					if tc.name == "partial" && reads == 2 {
						return "", vaultkv.ErrUnavailable
					}
					return "test-" + q.Selector.Key, nil
				},
			}
			g.primary.KVMount = "iori-kv"
			permit, err := g.authorize(t.Context(), approval, ref, []string{"ca", "dsn"}, digests)
			var values []string
			if err == nil {
				values, err = permit.Read(t.Context())
				if second, again := permit.Read(t.Context()); !errors.Is(again, vaultkv.ErrUnavailable) || len(second) != 0 {
					t.Fatal("reused permit")
				}
			}
			if reads != tc.reads || checks != tc.checks {
				t.Fatalf("reads=%d checks=%d err=%v", reads, checks, err)
			}
			if tc.name == "approved" {
				if err != nil || !slices.Equal(values, []string{"test-ca", "test-dsn"}) {
					t.Fatalf("approval failed: %v", err)
				}
			} else if !errors.Is(err, vaultkv.ErrUnavailable) || len(values) > 0 {
				t.Fatal("returned stale or partial values")
			}
		})
	}
}

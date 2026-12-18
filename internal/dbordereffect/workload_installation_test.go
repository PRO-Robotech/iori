// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"errors"
	"testing"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
)

func installedDatabaseFixture(f *workloadApprovalFixture) (dborderowner.Config, DatabaseComponentProfile) {
	cfg := f.cfg
	registry := dborderowner.Config{
		Scope:     dborderowner.Scope{InstallationID: cfg.Key.InstallationID, Address: cfg.Key.Address},
		ClusterID: cfg.ClusterID, Vault: cfg.DatabaseVault, VaultPathPrefix: "database/data/workloads/",
		NamespaceUID: "5109bf52-d02b-4af5-be60-bf6cefe901b9",
	}
	return registry, DatabaseComponentProfile{
		OwnerID: cfg.Key.OwnerID, TargetID: cfg.Key.TargetID, ComponentID: cfg.ComponentID,
		ProfileID: cfg.ProfileID, ProfileDigest: cfg.ProfileDigest, VaultAudience: cfg.VaultAudience, FederationAudience: cfg.FederationAudience,
		Targets: cfg.Targets, Launch: cfg.Launch, Material: cfg.Material, PreparationIdentity: cfg.PreparationIdentity,
	}
}

func TestInstalledDatabaseApproverDerivesLiveEnrollment(t *testing.T) {
	for _, stage := range []string{"prepare", "sealed"} {
		for _, mismatch := range []string{"", "namespace", "service-account", "kaname-subject", "kaname-client", "component", "cluster", "environment", "revoked", "changed-enrollment"} {
			t.Run(stage+"/"+mismatch, func(t *testing.T) {
				f := newRegisteredDatabaseWorkloadFixture(t, referencemeta.DatabaseVerifierRole)
				reg, p := installedDatabaseFixture(f)
				identityReads, checks := 0, 0
				p.PreparationIdentity = preparationIdentityFunc(func(_ context.Context, q kubeobserve.ProfileIdentityQuery) error {
					identityReads++
					if string(q.NamespaceUID) != f.cfg.NamespaceUID || string(q.ServiceAccountUID) != f.cfg.ServiceAccountUID {
						return kubeobserve.ErrProfileIdentityMismatch
					}
					return nil
				})
				spare := p
				spare.ComponentID = "web"
				profiles := []DatabaseComponentProfile{spare, p}
				approve, err := NewInstalledDatabaseApprover(reg, profiles, func(_ context.Context, subject, object, relation string) (bool, error) {
					if subject != "service_account:"+f.cfg.ServiceAccountID || object != "iori_database:"+registeredDatabaseTestSource(f, registeredNotesOrder) || relation != "v_usedatabase" {
						t.Fatal("grant differs from the active application")
					}
					checks++
					if mismatch == "changed-enrollment" && checks == 2 {
						f.target.LiveWorkloadIdentity.ClientId = "soc00000000000000002"
					}
					return mismatch != "revoked", nil
				})
				if err != nil {
					t.Fatal(err)
				}
				profiles[1] = DatabaseComponentProfile{}
				req := f.request
				if stage == "prepare" {
					req.Peer.Role = referencemeta.DatabaseProvisionerRole
					req.Query.Scope.LaunchPlanDigest = ""
					req.Query.PrepareSpecDigest = f.target.Current.SpecDigest
				}
				switch mismatch {
				case "namespace":
					req.Query.Scope.NamespaceUID = reg.NamespaceUID
				case "service-account":
					req.Query.Scope.ServiceAccountUID = "5109bf52-d02b-4af5-be60-bf6cefe901b7"
				case "kaname-subject":
					req.Query.ServiceAccountID = "sva00000000000000002"
				case "kaname-client":
					req.Query.ClientID = "soc00000000000000002"
				case "component":
					req.Query.Scope.ComponentID = "other"
				case "cluster":
					req.Query.Scope.ClusterID = "other-cluster"
				case "environment":
					req.Query.Scope.EnvironmentID = "ien-11111111111111111"
				}
				result, err := approve(t.Context(), req)
				if mismatch == "" {
					if err != nil || len(result.Slots) != len(req.Query.Selectors) || checks != 2 || (stage == "prepare" && identityReads != 2) {
						t.Fatalf("expected fresh enrollment, got slots=%d grant checks=%d identity reads=%d err=%v", len(result.Slots), checks, identityReads, err)
					}
					return
				}
				if result.Slots != nil || (err != nil && !errors.Is(err, dborderowner.ErrUnavailable)) {
					t.Fatalf("unexpected approval: %d slots, %v", len(result.Slots), err)
				}
				if mismatch != "revoked" && mismatch != "changed-enrollment" && checks != 0 {
					t.Fatalf("unverified enrollment reached IAM %d times", checks)
				}
			})
		}
	}
}

func TestInstalledDatabaseApproverRejectsInvalidProfile(t *testing.T) {
	f := newRegisteredDatabaseWorkloadFixture(t, referencemeta.DatabaseVerifierRole)
	reg, p := installedDatabaseFixture(f)
	check := func(context.Context, string, string, string) (bool, error) {
		t.Fatal("unexpected IAM call")
		return false, nil
	}
	for _, bad := range [][]DatabaseComponentProfile{nil, {p, p}, {{}}} {
		if _, err := NewInstalledDatabaseApprover(reg, bad, check); !errors.Is(err, dborderowner.ErrInvalid) {
			t.Error("accepted absent or ambiguous profile")
		}
	}
	for _, mutate := range []func(*DatabaseComponentProfile){
		func(q *DatabaseComponentProfile) { q.OwnerID = "" },
		func(q *DatabaseComponentProfile) { q.ComponentID = "../other" },
		func(q *DatabaseComponentProfile) { q.VaultAudience = q.FederationAudience },
		func(q *DatabaseComponentProfile) { q.ProfileDigest = "" },
		func(q *DatabaseComponentProfile) { q.Targets = nil },
		func(q *DatabaseComponentProfile) { q.Launch = nil },
		func(q *DatabaseComponentProfile) { q.PreparationIdentity = nil },
		func(q *DatabaseComponentProfile) { q.Material = nil },
	} {
		bad := p
		mutate(&bad)
		if _, err := NewInstalledDatabaseApprover(reg, []DatabaseComponentProfile{bad}, check); !errors.Is(err, dborderowner.ErrInvalid) {
			t.Fatal("accepted incomplete profile")
		}
	}
	if _, err := NewInstalledDatabaseApprover(reg, []DatabaseComponentProfile{p}, nil); !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatal("missing IAM authority accepted")
	}
}

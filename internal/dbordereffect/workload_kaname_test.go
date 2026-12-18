// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	registeredNotesOrder   = "notes-db"
	registeredReportsOrder = "reports-db"
)

func registeredDatabaseTestSource(f *workloadApprovalFixture, order string) string {
	key, a := f.cfg.Key, f.cfg.Key.Address
	return databaseidentity.SourceID(key.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID, order)
}

func newRegisteredDatabaseWorkloadFixture(t *testing.T, role referencemeta.DatabaseOwnerRole) *workloadApprovalFixture {
	t.Helper()
	f := newWorkloadApprovalFixture(t, role)
	f.cfg.Authorize = nil
	f.cfg.PreparationIdentity = preparationIdentityFunc(func(context.Context, kubeobserve.ProfileIdentityQuery) error { return nil })
	f.cfg.ServiceAccountID, f.cfg.ClientID = "sva00000000000000001", "soc00000000000000001"
	f.request.Query.ServiceAccountID, f.request.Query.ClientID = f.cfg.ServiceAccountID, f.cfg.ClientID
	f.config.Delivery.SubjectID = "service_account:" + f.cfg.ServiceAccountID
	f.config.Delivery.KeyID = f.cfg.ClientID
	f.sealMaterial(t)
	f.target.LiveWorkloadIdentity = &ioriv1.LiveWorkloadIdentity{
		ClusterId: f.cfg.ClusterID, ServiceAccountId: f.cfg.ServiceAccountID, ClientId: f.cfg.ClientID, Audience: f.cfg.VaultAudience,
		ExpiresAt: timestamppb.New(time.Now().Add(time.Minute)),
	}
	source := registeredDatabaseTestSource(f, registeredNotesOrder)
	version := databaseidentity.RegisteredVersion(time.Date(2026, 7, 2, 12, 0, 0, 41000, time.UTC))
	component := &ioriv1.ComponentSpec{ComponentId: f.cfg.ComponentID}
	for i := range f.request.Query.Selectors {
		selector := &f.request.Query.Selectors[i]
		selector.SourceID, selector.Version = source, version
		f.plan.Bindings[i].ID, f.plan.Bindings[i].Version = source, version
		component.Bindings = append(component.Bindings, &ioriv1.EnvBinding{Kind: "database", EnvName: selector.Slot,
			Ref: &ioriv1.ExternalRef{Id: selector.SourceID, Version: selector.Version}, Key: selector.Key})
	}
	f.target.Current.Spec = &ioriv1.ApplicationSpec{SchemaVersion: "2", Components: []*ioriv1.ComponentSpec{component},
		DatabaseRequests: []*ioriv1.DatabaseRequest{
			{Id: registeredNotesOrder, Class: spec.DatabaseClassPostgresSmall},
			{Id: registeredReportsOrder, Class: spec.DatabaseClassPostgresSmall},
		}}
	return f
}

func TestRegisteredDatabaseWorkloadSealedApprovalMatchesBothDeclarations(t *testing.T) {
	type change func(*workloadApprovalFixture)
	changes := []struct {
		name   string
		mutate change
	}{
		{"source of another accepted order", func(f *workloadApprovalFixture) {
			f.target.Current.Spec.Components[0].Bindings[0].Ref.Id = registeredDatabaseTestSource(f, registeredReportsOrder)
		}},
		{"previous registration version", func(f *workloadApprovalFixture) {
			f.target.Current.Spec.Components[0].Bindings[0].Ref.Version = "initial-1234"
		}},
		{"different key", func(f *workloadApprovalFixture) {
			f.target.Current.Spec.Components[0].Bindings[0].Key = "ca"
		}},
		{"different slot", func(f *workloadApprovalFixture) {
			f.target.Current.Spec.Components[0].Bindings[0].EnvName = "MOVED_DSN"
		}},
		{"incomplete database declaration", func(f *workloadApprovalFixture) {
			component := f.target.Current.Spec.Components[0]
			component.Bindings = component.Bindings[:1]
		}},
		{"extra database declaration", func(f *workloadApprovalFixture) {
			component := f.target.Current.Spec.Components[0]
			component.Bindings = append(component.Bindings, &ioriv1.EnvBinding{
				Kind: "database", EnvName: "EXTRA", Key: "ca",
				Ref: &ioriv1.ExternalRef{Id: component.Bindings[0].Ref.Id, Version: component.Bindings[0].Ref.Version},
			})
		}},
		{"only declared in another component", func(f *workloadApprovalFixture) {
			f.target.Current.Spec.Components[0].ComponentId = "different-worker"
		}},
		{"order absent from accepted revision", func(f *workloadApprovalFixture) {
			f.target.Current.Spec.DatabaseRequests = f.target.Current.Spec.DatabaseRequests[1:]
		}},
		{"expired enrollment", func(f *workloadApprovalFixture) {
			f.target.LiveWorkloadIdentity.ExpiresAt = timestamppb.New(time.Now().Add(-time.Second))
		}},
		{"different workload client", func(f *workloadApprovalFixture) {
			f.target.LiveWorkloadIdentity.ClientId = "soc00000000000000002"
		}},
	}
	for _, tc := range changes {
		t.Run("opening/"+tc.name, func(t *testing.T) {
			f := newRegisteredDatabaseWorkloadFixture(t, referencemeta.DatabaseVerifierRole)
			tc.mutate(f)
			calls := 0
			approve, err := NewRegisteredDatabaseWorkloadApprover(f.cfg, func(context.Context, string, string, string) (bool, error) {
				calls++
				return true, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			got, err := approve(t.Context(), f.request)
			if err != nil || got.Slots != nil || calls != 0 || f.materialConfigMap != "" {
				t.Fatalf("invalid opening read reached authentication or material: %v, slots %d, IAM calls %d", err, len(got.Slots), calls)
			}
		})
		t.Run("closing/"+tc.name, func(t *testing.T) {
			f := newRegisteredDatabaseWorkloadFixture(t, referencemeta.DatabaseVerifierRole)
			calls := 0
			approve, err := NewRegisteredDatabaseWorkloadApprover(f.cfg, func(context.Context, string, string, string) (bool, error) {
				calls++
				if calls == 2 {
					tc.mutate(f)
				}
				return true, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			got, err := approve(t.Context(), f.request)
			if !errors.Is(err, dborderowner.ErrUnavailable) || got.Slots != nil || calls != 2 || f.targetReads != 2 {
				t.Fatalf("changed closing declaration or enrollment was accepted: %v, slots %d, IAM calls %d, targets %d",
					err, len(got.Slots), calls, f.targetReads)
			}
		})
	}
}

func TestRegisteredDatabaseWorkloadRechecksKanameAroundMaterial(t *testing.T) {
	for _, tc := range []struct {
		name      string
		prepare   bool
		denyAfter bool
		want      int
	}{
		{name: "sealed", want: 2},
		{name: "sealed revoked after material", denyAfter: true},
		{name: "preparation", prepare: true, want: 2},
		{name: "preparation revoked after UID recheck", prepare: true, denyAfter: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			role := referencemeta.DatabaseVerifierRole
			if tc.prepare {
				role = referencemeta.DatabaseProvisionerRole
			}
			f := newRegisteredDatabaseWorkloadFixture(t, role)
			if tc.prepare {
				f.request.Query.Scope.LaunchPlanDigest = ""
				f.request.Query.PrepareSpecDigest = f.target.Current.SpecDigest
			}
			calls, identityReads := 0, 0
			f.cfg.PreparationIdentity = preparationIdentityFunc(func(_ context.Context, identity kubeobserve.ProfileIdentityQuery) error {
				identityReads++
				if identity.ClusterID != f.cfg.ClusterID || identity.AccountID != f.cfg.Key.Address.AccountID ||
					identity.ApplicationID != f.cfg.Key.Address.ApplicationID || string(identity.NamespaceUID) != f.cfg.NamespaceUID ||
					string(identity.ServiceAccountUID) != f.cfg.ServiceAccountUID {
					t.Fatal("unexpected Kubernetes lifetime read")
				}
				return nil
			})
			source := registeredDatabaseTestSource(f, registeredNotesOrder)
			approve, err := NewRegisteredDatabaseWorkloadApprover(f.cfg, func(_ context.Context, actor, object, relation string) (bool, error) {
				calls++
				if actor != "service_account:"+f.cfg.ServiceAccountID || object != "iori_database:"+source || relation != "v_usedatabase" ||
					f.targetReads != 1 || (tc.prepare && identityReads != calls) ||
					(!tc.prepare && (f.materialConfigMap != "") != (calls == 2)) {
					t.Fatal("database grant was checked outside the exact workload and preparation order")
				}
				return !(tc.denyAfter && calls == 2), nil
			})
			if err != nil {
				t.Fatal(err)
			}
			got, err := approve(t.Context(), f.request)
			if err != nil || len(got.Slots) != tc.want || calls != 2 {
				t.Fatalf("grant result %v, %d slots, %d Kaname calls", err, len(got.Slots), calls)
			}
			if tc.want > 0 && !sameDatabaseSelectors(databaseSlotSelectors(got.Slots), f.request.Query.Selectors) {
				t.Fatal("approved slots differ from the selected database declarations")
			}
			for _, slot := range got.Slots {
				if slot.Reference.Valid() != !tc.prepare {
					t.Fatal("unexpected physical reference in this approval mode")
				}
			}
		})
	}
}

func TestRegisteredDatabaseWorkloadPreparationRejectsForeignOrderAndClosingDrift(t *testing.T) {
	for _, tc := range []struct {
		name     string
		change   func(*workloadApprovalFixture)
		onClose  bool
		want     error
		wantCall int
	}{
		{name: "source from adjacent Environment",
			change: func(f *workloadApprovalFixture) {
				key, a := f.cfg.Key, f.cfg.Key.Address
				source := databaseidentity.SourceID(key.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID,
					"ien-00000000000000001", registeredNotesOrder)
				for i := range f.request.Query.Selectors {
					f.request.Query.Selectors[i].SourceID = source
					f.target.Current.Spec.Components[0].Bindings[i].Ref.Id = source
				}
			}},
		{name: "different accepted slot set",
			change: func(f *workloadApprovalFixture) {
				component := f.target.Current.Spec.Components[0]
				component.Bindings[0].Key = "ca"
			}, onClose: true, want: dborderowner.ErrUnavailable, wantCall: 2},
		{name: "wrong role",
			change: func(f *workloadApprovalFixture) {
				f.request.Peer.Role = referencemeta.DatabaseVerifierRole
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRegisteredDatabaseWorkloadFixture(t, referencemeta.DatabaseProvisionerRole)
			f.request.Query.Scope.LaunchPlanDigest = ""
			f.request.Query.PrepareSpecDigest = f.target.Current.SpecDigest
			slices.Reverse(f.request.Query.Selectors)
			if !tc.onClose {
				tc.change(f)
			}
			calls := 0
			approve, err := NewRegisteredDatabaseWorkloadApprover(f.cfg, func(context.Context, string, string, string) (bool, error) {
				calls++
				if tc.onClose && calls == 2 {
					tc.change(f)
				}
				return true, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			got, err := approve(t.Context(), f.request)
			if !errors.Is(err, tc.want) || got.Slots != nil || calls != tc.wantCall {
				t.Fatalf("preparation returned %d slots, %v and %d Kaname calls", len(got.Slots), err, calls)
			}
		})
	}
}

func TestRegisteredDatabaseWorkloadRequiresBothOrdersInTheBatch(t *testing.T) {
	for _, dropReports := range []bool{false, true} {
		name := "both grants active"
		if dropReports {
			name = "one grant revoked after material"
		}
		t.Run(name, func(t *testing.T) {
			f := newRegisteredDatabaseWorkloadFixture(t, referencemeta.DatabaseVerifierRole)
			notes, reports := registeredDatabaseTestSource(f, registeredNotesOrder), registeredDatabaseTestSource(f, registeredReportsOrder)
			reportsPath := "database/data/env/reports-binding"
			f.target.Current.Spec.Components[0].Bindings[1].Ref.Id = reports
			f.request.Query.Selectors[1].SourceID = reports
			f.plan.Bindings[1].ID = reports
			f.plan.Render[1].VaultDataPath, f.plan.Render[1].VaultKVVersion = reportsPath, 8
			f.config.Delivery.Bindings[1].Reference = workloaddelivery.Reference{Path: reportsPath, Version: "8"}
			f.sealMaterial(t)
			var objects []string
			approve, err := NewRegisteredDatabaseWorkloadApprover(f.cfg, func(_ context.Context, actor, object, relation string) (bool, error) {
				if actor != "service_account:"+f.cfg.ServiceAccountID || relation != "v_usedatabase" {
					t.Fatal("batch used a foreign subject or relation")
				}
				objects = append(objects, object)
				return !dropReports || object != "iori_database:"+reports || f.materialConfigMap == "", nil
			})
			if err != nil {
				t.Fatal(err)
			}
			got, err := approve(t.Context(), f.request)
			if err != nil || !slices.Equal(objects, []string{
				"iori_database:" + notes, "iori_database:" + reports, "iori_database:" + notes, "iori_database:" + reports,
			}) {
				t.Fatalf("grant checks did not cover both orders around the material read: %v, checks %v", err, objects)
			}
			if dropReports {
				if got.Slots != nil {
					t.Fatalf("revoked grant produced %d approved slots", len(got.Slots))
				}
				return
			}
			if !sameDatabaseSelectors(databaseSlotSelectors(got.Slots), f.request.Query.Selectors) {
				t.Fatal("both active orders did not produce the exact approved batch")
			}
		})
	}
}

func TestRegisteredDatabaseWorkloadRequiresNativeGrantReader(t *testing.T) {
	f := newRegisteredDatabaseWorkloadFixture(t, referencemeta.DatabaseVerifierRole)
	if _, err := NewRegisteredDatabaseWorkloadApprover(f.cfg, nil); !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatalf("missing live Kaname grant reader was accepted: %v", err)
	}
	f.cfg.AuthorizePreparation = func(context.Context, DatabaseWorkloadPreparationGrant) (bool, time.Time, error) {
		t.Fatal("provisioner called a substituted approval callback")
		return true, time.Time{}, nil
	}
	if _, err := NewRegisteredDatabaseWorkloadApprover(f.cfg, func(context.Context, string, string, string) (bool, error) {
		return false, nil
	}); !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatalf("registered approver accepted an injected authorization decision: %v", err)
	}
}

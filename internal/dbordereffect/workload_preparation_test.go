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

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type preparationIdentityFunc func(context.Context, kubeobserve.ProfileIdentityQuery) error

func (f preparationIdentityFunc) Check(ctx context.Context, q kubeobserve.ProfileIdentityQuery) error {
	return f(ctx, q)
}

func TestDatabaseWorkloadPreparationBindsCurrentNativeEvidence(t *testing.T) {
	for _, tc := range []struct {
		name         string
		change       func(*workloadApprovalFixture)
		identityErr  error
		grantAllowed bool
		wantErr      error
		grantReads   int
		want         int
	}{
		{name: "whole declaration", grantAllowed: true, grantReads: 1, want: 2},
		{name: "grant revoked", grantReads: 1},
		{name: "verifier", change: func(f *workloadApprovalFixture) { f.request.Peer.Role = referencemeta.DatabaseVerifierRole }},
		{name: "mixed scope", change: func(f *workloadApprovalFixture) { f.request.Query.Scope.LaunchPlanDigest = f.plan.LaunchPlanDigest }},
		{name: "wrong application", change: func(f *workloadApprovalFixture) { f.request.Query.Scope.ApplicationID = "iap-10000000000000000" }},
		{name: "wrong environment", change: func(f *workloadApprovalFixture) { f.request.Query.Scope.EnvironmentID = "ien-10000000000000000" }},
		{name: "wrong cluster", change: func(f *workloadApprovalFixture) { f.request.Query.Scope.ClusterID = "another-cluster" }},
		{name: "wrong account", change: func(f *workloadApprovalFixture) { f.request.Query.Scope.AccountID = "acc-other" }},
		{name: "foreign client", change: func(f *workloadApprovalFixture) { f.request.Query.ClientID = "soc00000000000000002" }},
		{name: "foreign audience", change: func(f *workloadApprovalFixture) { f.target.LiveWorkloadIdentity.Audience = f.cfg.FederationAudience }},
		{name: "stale declaration", change: func(f *workloadApprovalFixture) { f.request.Query.PrepareSpecDigest = testApprovalDigest("d") }},
		{name: "stale assignment", change: func(f *workloadApprovalFixture) { f.request.Query.Scope.AssignmentGeneration = "6" }},
		{name: "foreign order", change: func(f *workloadApprovalFixture) { f.request.Query.Selectors[0].SourceID = "other-order" }},
		{name: "unaccepted reissue", change: func(f *workloadApprovalFixture) { f.request.Query.Selectors[0].Version = "next" }},
		{name: "wrong key", change: func(f *workloadApprovalFixture) { f.request.Query.Selectors[0].Key = "dsn" }},
		{name: "replacement ServiceAccount", identityErr: kubeobserve.ErrProfileIdentityMismatch},
		{name: "Kubernetes unavailable", identityErr: errors.New("unavailable"), wantErr: dborderowner.ErrUnavailable},
		{name: "re-enrollment during grant read", grantAllowed: true, grantReads: 1, wantErr: dborderowner.ErrUnavailable, change: func(f *workloadApprovalFixture) {
			f.onGrant = func() { f.target.LiveWorkloadIdentity.ClientId = "soc00000000000000002" }
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newWorkloadApprovalFixture(t, referencemeta.DatabaseProvisionerRole)
			cfg, q := &f.cfg, &f.request.Query
			cfg.ServiceAccountID, cfg.ClientID = "sva00000000000000001", "soc00000000000000001"
			q.ServiceAccountID, q.ClientID = cfg.ServiceAccountID, cfg.ClientID
			q.Scope.LaunchPlanDigest, q.PrepareSpecDigest = "", f.target.Current.SpecDigest
			slices.Reverse(q.Selectors)
			f.target.LiveWorkloadIdentity = &ioriv1.LiveWorkloadIdentity{
				ClusterId: cfg.ClusterID, ServiceAccountId: cfg.ServiceAccountID, ClientId: cfg.ClientID, Audience: cfg.VaultAudience,
				ExpiresAt: timestamppb.New(time.Now().Add(time.Minute)),
			}
			component := &ioriv1.ComponentSpec{ComponentId: cfg.ComponentID}
			for _, selector := range q.Selectors {
				component.Bindings = append(component.Bindings, &ioriv1.EnvBinding{
					Kind: "database", EnvName: selector.Slot, Key: selector.Key,
					Ref: &ioriv1.ExternalRef{Id: selector.SourceID, Version: selector.Version},
				})
			}
			f.target.Current.Spec.Components = []*ioriv1.ComponentSpec{component}
			identityReads, grantReads := 0, 0
			cfg.PreparationIdentity = preparationIdentityFunc(func(_ context.Context, identity kubeobserve.ProfileIdentityQuery) error {
				identityReads++
				expected := kubeobserve.ProfileIdentityQuery{ClusterID: cfg.ClusterID, AccountID: cfg.Key.Address.AccountID,
					ApplicationID: cfg.Key.Address.ApplicationID, NamespaceUID: kubeobserve.UID(cfg.NamespaceUID),
					ServiceAccountUID: kubeobserve.UID(cfg.ServiceAccountUID)}
				if identity != expected {
					t.Fatal("database preparation changed the Kubernetes scope")
				}
				return tc.identityErr
			})
			cfg.AuthorizePreparation = func(_ context.Context, grant DatabaseWorkloadPreparationGrant) (bool, time.Time, error) {
				grantReads++
				if grant.Scope != q.Scope || grant.SpecDigest != q.PrepareSpecDigest || grant.ServiceAccountID != cfg.ServiceAccountID ||
					grant.ClientID != cfg.ClientID || grant.Vault != cfg.DatabaseVault || !slices.Equal(grant.Selectors, q.Selectors) {
					t.Fatal("database preparation changed the Kaname grant selectors")
				}
				if f.onGrant != nil {
					f.onGrant()
				}
				return tc.grantAllowed, f.grantExpiry, nil
			}
			if tc.change != nil {
				tc.change(f)
			}
			got, err := f.approve(t)
			if len(got.Slots) != tc.want || !errors.Is(err, tc.wantErr) || grantReads != tc.grantReads || f.launchComponent != "" || f.checked != nil {
				t.Fatalf("got %d slots, %d grant reads and error %v", len(got.Slots), grantReads, err)
			}
			if tc.want > 0 {
				if identityReads != 2 || f.targetReads != 2 || got.PrepareSpecDigest != q.PrepareSpecDigest || !got.ExpiresAt.Equal(f.grantExpiry) {
					t.Fatal("positive preparation did not bracket the authorization with live evidence")
				}
				for i, slot := range got.Slots {
					if slot.Selector != q.Selectors[i] || slot.Reference != (workloaddelivery.Reference{}) {
						t.Fatal("preparation grant contained a different selector or a preselected physical reference")
					}
				}
			}
		})
	}
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadplanapproval"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestWorkloadPreparationRequiresCurrentSelectedIdentity(t *testing.T) {
	key := workloadfence.Key{InstallationID: "installation", OwnerID: "worker-slot", TargetID: "worker-slot",
		Address: store.Address{AccountID: "acc0123456789abcdefg", ProjectID: "prj0123456789abcdefg",
			ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-0123456789abcdefg"}}
	address := key.Address
	_, digest, _ := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "workloads", TargetID: key.TargetID}})
	specDigest := "sha256:" + strings.Repeat("a", 64)
	target := &ioriv1.ControllerTarget{
		Target: &ioriv1.ControllerTargetSummary{Mode: "active", Generation: 1, Revision: proto.Int64(9), Address: &ioriv1.EnvironmentAddress{
			AccountId: address.AccountID, ProjectId: address.ProjectID, ApplicationId: address.ApplicationID, EnvironmentId: address.EnvironmentID}},
		PlanState: "usable", ProtectedTargets: []*ioriv1.FenceTarget{{Kind: "workloads", TargetId: key.TargetID}}, ProtectedTargetsDigest: digest,
		Current: &ioriv1.SpecSnapshot{Revision: 9, SpecDigest: specDigest, Spec: &ioriv1.ApplicationSpec{}},
		LiveWorkloadIdentity: &ioriv1.LiveWorkloadIdentity{ClusterId: "cluster", Audience: "urn:iori:vault:workload",
			ServiceAccountId: "sva00000000000000001", ClientId: "soc00000000000000001", ExpiresAt: timestamppb.New(time.Now().Add(time.Minute))},
	}
	scope, ok := currentPreparationScope(key, target)
	if !ok {
		t.Fatal("fixture has no active protected workload")
	}
	for _, tc := range []struct {
		name   string
		mutate func(*ioriv1.ControllerTarget)
		want   error
	}{
		{name: "current", mutate: func(*ioriv1.ControllerTarget) {}},
		{name: "foreign application", mutate: func(got *ioriv1.ControllerTarget) { got.Target.Address.ApplicationId = "iap-1123456789abcdefg" }, want: workloadfence.ErrStale},
		{name: "superseded revision", mutate: func(got *ioriv1.ControllerTarget) { got.Target.Revision, got.Current.Revision = proto.Int64(10), 10 }, want: workloadfence.ErrStale},
		{name: "different accepted spec", mutate: func(got *ioriv1.ControllerTarget) { got.Current.SpecDigest = "sha256:" + strings.Repeat("b", 64) }, want: workloadfence.ErrStale},
		{name: "open retirement", mutate: func(got *ioriv1.ControllerTarget) { got.MoreWorkloadRetirements = true }, want: workloadfence.ErrStale},
		{name: "absent selection", mutate: func(got *ioriv1.ControllerTarget) { got.LiveWorkloadIdentity = nil }, want: workloadfence.ErrUnavailable},
		{name: "different cluster", mutate: func(got *ioriv1.ControllerTarget) { got.LiveWorkloadIdentity.ClusterId = "other-cluster" }, want: workloadfence.ErrUnavailable},
		{name: "different audience", mutate: func(got *ioriv1.ControllerTarget) { got.LiveWorkloadIdentity.Audience = "urn:iori:other" }, want: workloadfence.ErrUnavailable},
		{name: "foreign key type", mutate: func(got *ioriv1.ControllerTarget) { got.LiveWorkloadIdentity.ClientId = "sva00000000000000001" }, want: workloadfence.ErrUnavailable},
		{name: "expired selection", mutate: func(got *ioriv1.ControllerTarget) {
			got.LiveWorkloadIdentity.ExpiresAt = timestamppb.New(time.Now().Add(-time.Second))
		}, want: workloadfence.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := proto.CloneOf(target)
			tc.mutate(got)
			prep := boundWorkloadPlanPreparation{
				material: workloadplanapproval.MaterialConfig{Key: key, VaultAudience: target.LiveWorkloadIdentity.Audience,
					Identity: kubeobserve.ProfileIdentityQuery{ClusterID: target.LiveWorkloadIdentity.ClusterId}},
				targets: preparationTargetReader(func(_ context.Context, env string) (*ioriv1.ControllerTarget, error) {
					if env != key.Address.EnvironmentID {
						t.Fatalf("requested foreign Environment %q", env)
					}
					return got, nil
				}),
			}
			_, selection, err := prep.readSelection(t.Context(), scope, specDigest)
			if !errors.Is(err, tc.want) {
				t.Fatalf("read selection returned %v, want %v", err, tc.want)
			}
			if tc.want == nil && (selection.serviceAccountID != target.LiveWorkloadIdentity.ServiceAccountId ||
				selection.clientID != target.LiveWorkloadIdentity.ClientId || !selection.expiresAt.Equal(target.LiveWorkloadIdentity.ExpiresAt.AsTime())) {
				t.Fatalf("preparation returned the wrong identity: %+v", selection)
			}
		})
	}
}

type preparationTargetReader func(context.Context, string) (*ioriv1.ControllerTarget, error)

func (f preparationTargetReader) GetTarget(ctx context.Context, id string) (*ioriv1.ControllerTarget, error) {
	return f(ctx, id)
}

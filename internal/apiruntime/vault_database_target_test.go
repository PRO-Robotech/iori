// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type databaseAssignmentFixture struct {
	nativeAssignmentFixture
	selection store.WorkloadEnrollment
}

func (f databaseAssignmentFixture) ReadInstallationDatabaseTarget(ctx context.Context, pin service.VaultWorkloadInstallation, address store.Address, component string) (*ioriv1.ControllerTarget, error) {
	target, err := f.ReadInstallationVaultWorkloadTarget(ctx, pin, address, component)
	if err != nil {
		return nil, err
	}
	target.LiveWorkloadIdentity = &ioriv1.LiveWorkloadIdentity{ClusterId: f.selection.ClusterID, Audience: f.selection.Audience,
		ServiceAccountId: f.selection.ServiceAccountID, ClientId: f.selection.ClientID, ExpiresAt: timestamppb.New(f.selection.ExpiresAt)}
	return target, nil
}

func TestDatabaseProjectionFreshWorkloadAndControllerProof(t *testing.T) {
	address := store.Address{AccountID: "acc00000000000000001", ProjectID: "prj00000000000000001", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}
	app := address
	app.EnvironmentID = ""
	now := time.Now().UTC().Truncate(time.Microsecond)
	enrollment := store.WorkloadEnrollment{Address: app, ClusterID: "iori-kind", Audience: "https://bao.example.test/workload",
		ServiceAccountID: "sva00000000000000001", ClientID: "soc00000000000000001", NativeSourceVersion: now, ExpiresAt: now.Add(time.Minute)}
	pin := service.VaultWorkloadInstallation{ControllerSubjectID: "sva00000000000000002", ControllerHomeAccountID: "acc00000000000000002", TargetID: "initial-workload"}
	digest := "sha256:" + strings.Repeat("a", 64)
	source := databaseAssignmentFixture{nativeAssignmentFixture: nativeAssignmentFixture{t: t, pin: pin, candidate: service.VaultWorkloadCandidate{
		Address: address, Generation: 1, Revision: 4, TargetsDigest: digest}}, selection: enrollment}
	allow, fence := true, true
	r := nativeWorkloadProjection{installationID: "installation", cluster: enrollment.ClusterID, audience: enrollment.Audience, assignments: source,
		config: NativeWorkloadProjectionConfig{Installation: pin, ComponentID: "app", ProfileID: "protected", ProfileDigest: digest,
			Fence: nativeFenceReader(func(_ context.Context, q effectreadback.WorkloadFenceQuery) (effectreadback.WorkloadFenceObservation, error) {
				if !fence || q.Scope.Address != address || q.Scope.SpecRevision != 4 {
					return effectreadback.WorkloadFenceObservation{}, vaultkv.ErrUnavailable
				}
				return effectreadback.WorkloadFenceObservation{WorkloadIdentity: workloadfence.WorkloadIdentity{
					ClusterID: enrollment.ClusterID, NamespaceUID: "68f4a635-5506-4d6f-84d9-7d0f290638f4", ServiceAccountUID: "404baf6e-f2dc-4da7-afaf-762059235fab", DeploymentUID: "dc82d9d7-7284-4e25-8888-14193a610339"}}, nil
			})},
		enrollments: nativeEnrollmentReader(func(_ context.Context, a store.Address, c string) (*store.WorkloadEnrollment, error) {
			if a != app || c != enrollment.ClusterID {
				return nil, vaultkv.ErrUnavailable
			}
			return &enrollment, nil
		}),
		subjects: nativeSubjectChecker(func(_ context.Context, subject, object, action string) (bool, error) {
			return allow && subject == "service_account:"+pin.ControllerSubjectID &&
				object == "iori_environment:"+address.EnvironmentID && action == "v_readcontrollertarget", nil
		}),
	}
	target, err := r.readDatabaseTarget(t.Context(), address)
	if err != nil || target.GetLiveWorkloadIdentity().GetClientId() != enrollment.ClientID {
		t.Fatalf("missing real identity: %v", err)
	}
	refused := func() {
		t.Helper()
		if got, err := r.readDatabaseTarget(t.Context(), address); got != nil || !errors.Is(err, vaultkv.ErrUnavailable) {
			t.Fatalf("inconsistent read: %v %v", got, err)
		}
	}
	allow = false
	refused()
	allow, fence = true, false
	refused()
	fence = true
	enrollment.ClientID = "soc00000000000000004"
	refused()
	enrollment = source.selection
	enrollment.ServiceAccountID = "sva00000000000000009"
	refused()
}

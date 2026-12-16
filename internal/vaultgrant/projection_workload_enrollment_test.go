// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	nativeWorkloadTestSVA      = "sva0123456789abcdefg"
	nativeWorkloadTestClientID = "soc0123456789abcdefg"
	nativeWorkloadTestAudience = "urn:iori:vault:workload"
)

type workloadEnrollmentReaderFunc func(context.Context, store.Address, string) (*store.WorkloadEnrollment, error)

func (f workloadEnrollmentReaderFunc) ReadWorkloadEnrollment(ctx context.Context, address store.Address, clusterID string) (*store.WorkloadEnrollment, error) {
	return f(ctx, address, clusterID)
}

func TestProjectionAuthorityChecksNativeWorkloadEnrollment(t *testing.T) {
	for _, test := range []struct {
		name      string
		change    func(*store.WorkloadEnrollment)
		absent    bool
		readErr   error
		wrongPeer bool
		current   bool
		uncertain bool
	}{
		{name: "current", current: true},
		{name: "no selection", absent: true},
		{name: "key rotated", change: func(row *store.WorkloadEnrollment) { row.ClientID = "soc1123456789abcdefg" }},
		{name: "different service account", change: func(row *store.WorkloadEnrollment) { row.ServiceAccountID = "sva1123456789abcdefg" }},
		{name: "different audience", change: func(row *store.WorkloadEnrollment) { row.Audience = "urn:iori:vault:other" }},
		{name: "expired", change: func(row *store.WorkloadEnrollment) { row.ExpiresAt = row.ExpiresAt.Add(-2 * time.Hour) }},
		{name: "wrong address", change: func(row *store.WorkloadEnrollment) { row.Address.EnvironmentID = "ien-123456789abcdefgh" }, uncertain: true},
		{name: "wrong cluster", change: func(row *store.WorkloadEnrollment) { row.ClusterID = "cluster-b" }, uncertain: true},
		{name: "invalid source version", change: func(row *store.WorkloadEnrollment) { row.NativeSourceVersion = time.Time{} }, uncertain: true},
		{name: "WAL unavailable", readErr: store.ErrWALUnavailable, uncertain: true},
		{name: "unconfirmed absence", readErr: store.ErrNotFound, uncertain: true},
		{name: "other mTLS peer", wrongPeer: true, uncertain: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture, query, profile := runtimeBindingFixtureFor(t)
			query.SubjectID, query.ClientID = "service_account:"+nativeWorkloadTestSVA, nativeWorkloadTestClientID
			fixture.subject = query.SubjectID
			request := workloadTargetRequestFor(query)
			enrollmentAddress := request.address()
			enrollmentAddress.EnvironmentID = ""
			now := time.Now().UTC().Truncate(time.Microsecond)
			selected := store.WorkloadEnrollment{Address: enrollmentAddress, ClusterID: query.Scope.ClusterID,
				ServiceAccountID: nativeWorkloadTestSVA, ClientID: nativeWorkloadTestClientID,
				Audience: nativeWorkloadTestAudience, ExpiresAt: now.Add(time.Hour), NativeSourceVersion: now.Add(-time.Hour)}
			if test.change != nil {
				test.change(&selected)
			}
			var enrollmentReads, targetReads atomic.Int32
			reader := workloadEnrollmentReaderFunc(func(_ context.Context, address store.Address, clusterID string) (*store.WorkloadEnrollment, error) {
				enrollmentReads.Add(1)
				if address != enrollmentAddress || clusterID != query.Scope.ClusterID {
					t.Errorf("selection lookup lost its application or cluster scope: %+v %q", address, clusterID)
				}
				if test.absent || test.readErr != nil {
					return nil, test.readErr
				}
				return &selected, nil
			})
			target := workloadTargetFixture(t, request)
			handler, err := NewProjectionAuthorityHandler(fixture.authority(t, profile), ProjectionAuthorityHandlerConfig{
				CallerURIs: []string{workloadTargetTestPeer, workloadTargetOtherPeer}, Timeout: maxWindow,
				Projects: []RoleProject{{AccountID: query.Scope.AccountID, ProjectID: query.Scope.ProjectID}},
				WorkloadEnrollments: []RuntimeBindingEnrollment{{Identity: query.identity(), CallerURIs: []string{workloadTargetTestPeer},
					TargetID: request.TargetID}},
				NativeWorkloadAudience: nativeWorkloadTestAudience, NativeWorkloadEnrollments: reader, WorkloadVaultNamespace: query.Scope.VaultNamespace,
				WorkloadTargets: workloadTargetReaderFunc(func(context.Context, store.Address, string, string) (*ioriv1.ControllerTarget, error) {
					targetReads.Add(1)
					return target, nil
				}),
			})
			if err != nil {
				t.Fatal(err)
			}
			peer := workloadTargetTestPeer
			if test.wrongPeer {
				peer = workloadTargetOtherPeer
			}
			transport := roleOwnerTestTLSClient(t, peer, handler.ServeHTTP)
			bindingClient, err := NewRuntimeBindingClient(transport)
			if err != nil {
				t.Fatal(err)
			}
			targetClient, err := NewWorkloadTargetClient(transport, request.InstallationID, request.VaultProfileDigest, request.Identity, request.TargetID)
			if err != nil {
				t.Fatal(err)
			}
			var bindingErr, targetErr error
			if test.uncertain {
				bindingErr, targetErr = vaultkv.ErrUnavailable, vaultkv.ErrUnavailable
			} else if !test.current {
				targetErr = ErrWorkloadTargetWithdrawn
			}
			if ok, err := bindingClient.AuthorizeRuntimeBindings(t.Context(), query); ok != test.current || !errors.Is(err, bindingErr) {
				t.Fatalf("runtime bindings = %t, %v, want %t, %v", ok, err, test.current, bindingErr)
			}
			if target, err := targetClient.GetTarget(t.Context(), query.Scope.EnvironmentID); (target != nil) != test.current || !errors.Is(err, targetErr) {
				t.Fatalf("target present = %t, %v, want %t, %v", target != nil, err, test.current, targetErr)
			}
			wantReads := int32(2)
			if test.wrongPeer {
				wantReads = 0
			}
			if enrollmentReads.Load() != wantReads {
				t.Fatalf("selection read %d times, want %d", enrollmentReads.Load(), wantReads)
			}
			fixture.mu.Lock()
			defer fixture.mu.Unlock()
			if !test.current && (targetReads.Load() != 0 || len(fixture.reads) != 0 || len(fixture.checks) != 0) {
				t.Fatal("unverified enrollment reached target, resource or IAM readers")
			}
			if test.current && (targetReads.Load() != 1 || len(fixture.registrations) != 2 || len(fixture.checks) != 2) {
				t.Fatal("selection check replaced the independent target, registration or IAM reads")
			}
		})
	}
}

func TestProjectionAuthorityRequiresNativeWorkloadReader(t *testing.T) {
	fixture, query, profile := runtimeBindingFixtureFor(t)
	query.SubjectID, query.ClientID = "service_account:"+nativeWorkloadTestSVA, nativeWorkloadTestClientID
	config := ProjectionAuthorityHandlerConfig{
		CallerURIs: []string{workloadTargetTestPeer}, Timeout: maxWindow,
		Projects:               []RoleProject{{AccountID: query.Scope.AccountID, ProjectID: query.Scope.ProjectID}},
		WorkloadEnrollments:    []RuntimeBindingEnrollment{{Identity: query.identity(), CallerURIs: []string{workloadTargetTestPeer}}},
		NativeWorkloadAudience: nativeWorkloadTestAudience,
	}
	var typedNil *store.Store
	for _, reader := range []WorkloadEnrollmentReader{nil, typedNil} {
		config.NativeWorkloadEnrollments = reader
		if handler, err := NewProjectionAuthorityHandler(fixture.authority(t, profile), config); handler != nil || err == nil {
			t.Fatal("native workload enrollment started without an authoritative reader")
		}
	}
}

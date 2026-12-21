// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
	cnpgkube "github.com/PRO-Robotech/iori/internal/cnpgmetrics/kube"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderstatus"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestNativeOrderStatusBindsLiveDatabaseToCurrentAcceptedOrder(t *testing.T) {
	for _, tc := range []struct {
		name               string
		changes            string
		reason             string
		want               error
		orderReads, probes int
	}{
		{"accepted order", "unprovisioned", dborderstatus.WaitingForResources, nil, 2, 0},
		{"pinned CNPG resources", "unpublished", dborderstatus.WaitingForBinding, nil, 2, 0},
		{"definitive stopped order", "stopped", dborderstatus.ProvisioningFailed, nil, 2, 0},
		{"verified PostgreSQL", "", dborderstatus.PostgreSQLReady, nil, 2, 1},
		{"metrics prove the exact published Cluster", "metrics", dborderstatus.PostgreSQLReady, nil, 2, 1},
		{"metrics unavailable leaves status intact", "metrics-failed", dborderstatus.PostgreSQLReady, nil, 2, 1},
		{"metrics revoked at closing WAL read", "metrics-wal-changed", "", dborderowner.ErrUnavailable, 2, 1},
		{"configured publication alone", "no-sql-reader", "", dborderowner.ErrUnavailable, 1, 0},
		{"SQL refused", "without-sql", "", dborderowner.ErrUnavailable, 1, 1},
		{"different published material", "wrong-digest", "", dborderowner.ErrUnavailable, 1, 1},
		{"different sealed source", "wrong-source-digest", "", dborderowner.ErrUnavailable, 1, 1},
		{"OpenBao enrollment changed", "wrong-generation", "", dborderowner.ErrUnavailable, 1, 1},
		{"stale SQL", "stale-sql", "", dborderowner.ErrUnavailable, 1, 1},
		{"other database probe", "wrong-order", "", dborderowner.ErrUnavailable, 1, 1},
		{"other environment", "foreign", "", dborderowner.ErrDenied, 0, 0},
		{"other source", "foreign-source", "", dborderowner.ErrDenied, 0, 0},
		{"assignment drift", "old-assignment", "", dborderowner.ErrDenied, 0, 0},
		{"declaration drift", "old-spec", "", dborderowner.ErrDenied, 0, 0},
		{"not yet admitted", "not-admitted", "", dborderowner.ErrNotFound, 1, 0},
		{"forged same-generation admission digest", "bad-admission", "", dborderowner.ErrDenied, 1, 0},
		{"changed workload during verification", "new-workload", "", dborderowner.ErrDenied, 2, 1},
		{"changed WAL", "wal-changed", "", dborderowner.ErrUnavailable, 2, 1},
		{"changed publication", "publication-changed", "", dborderowner.ErrUnavailable, 2, 1},
		{"published Cluster UID replaced during the SQL probe", "cluster-uid-changed", "", dborderowner.ErrUnavailable, 2, 1},
		{"changed sealed source on the second WAL read", "source-digest-changed", "", dborderowner.ErrUnavailable, 2, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			registry, fixture, pair := registryFixture(t)
			pin, err := registry.Workload.pin()
			if err != nil {
				t.Fatal(err)
			}
			key := dborderowner.Key{Scope: pair.Scope, RequestID: "primary"}
			a := key.Scope.Address
			subject := "service_account:" + registry.ControllerID
			sources, err := projectTarget(fixture.target, key.Scope, subject, pin)
			if err != nil || len(sources) != 1 {
				t.Fatalf("invalid fixture target: %v", err)
			}
			source := sources[0]
			admission, proof, err := fixture.Admit(t.Context(), source)
			if err != nil {
				t.Fatal(err)
			}
			accepted, err := fixture.Accept(t.Context(), admission, proof)
			if err != nil {
				t.Fatal(err)
			}
			sourceID := databaseidentity.SourceID(key.Scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID, key.RequestID)
			publication := dborderowner.Publication{
				Key: key, AttemptID: accepted.AttemptID, Resources: fixture.resources, Vault: fixture.vault,
				SourceDigest: bridgeDigest, EvidenceDigest: bridgeDigest, PublishedAt: time.Now().Add(-time.Hour).UTC(),
				Binding: dborderowner.Binding{SourceID: sourceID, LogicalVersion: "initial",
					Reference: workloaddelivery.Reference{Path: "database/data/orders/" + sourceID, Version: "1"}},
				Enrollment: databaseidentity.OpenBaoEnrollment{Generation: bridgeAttempt, NamespaceID: "provider", MountAccessor: "kv_provider"},
			}
			basis := dborderstatus.Basis{
				InstallationID: key.Scope.InstallationID, Address: a, RequestID: key.RequestID, SourceID: sourceID,
				Class: source.Class, SpecDigest: source.SpecDigest, ControllerSubjectID: subject,
				ProtectedTargetsDigest: source.ProtectedTargetsDigest, Revision: source.SpecRevision, AssignmentGeneration: source.AssignmentGeneration,
			}
			payload := "sha256:" + strings.Repeat("a", 64)
			material := "sha256:" + strings.Repeat("c", 64)
			approval := store.WALApproval{Generation: 17, Standby: "bound-standby"}
			snapshot := dborderowner.ProviderOrderStatus{
				Order: dborderowner.Order{Accepted: accepted, Resources: &fixture.resources, ResourceEvidenceDigest: bridgeDigest, Publication: &publication},
				WAL:   approval, BindingPayloadDigest: payload, BindingPublishedMaterialDigest: material,
			}
			authority := &NativePublicationAuthority{
				installation: pin, subject: subject,
				profile: NativeDatabaseProviderProfileSession{Scope: key.Scope, ClusterID: fixture.resources.ClusterID,
					ProviderNamespaceUID: fixture.resources.NamespaceUID, Vault: fixture.vault, ReadTarget: registry.ReadTarget},
			}
			var orderReads, probes, ownershipReads int
			evidenceUntil := time.Now().Add(time.Second).UTC()
			reader := nativeOrderStatusReader{
				authority: authority,
				readOrder: func(ctx context.Context, asked dborderowner.Key) (dborderowner.ProviderOrderStatus, error) {
					orderReads++
					if asked != key {
						t.Fatal("read material for a neighboring database")
					}
					if tc.changes == "not-admitted" {
						return dborderowner.ProviderOrderStatus{}, dborderowner.ErrNotFound
					}
					result := snapshot
					if orderReads == 2 {
						switch tc.changes {
						case "wal-changed", "metrics-wal-changed":
							result.WAL.Primary.Timeline = "2"
						case "source-digest-changed":
							result.BindingPublishedMaterialDigest = "sha256:" + strings.Repeat("d", 64)
						case "cluster-uid-changed":
							replacement := publication
							replacement.Resources.DatabaseClusterUID = "00000000-0000-4000-8000-000000000098"
							result.Order.Publication, result.Order.Resources = &replacement, &replacement.Resources
						case "publication-changed":
							replacement := publication
							replacement.PublishedAt = time.Now().UTC()
							result.Order.Publication = &replacement
						}
					}
					return result, ctx.Err()
				},
				readMetrics: func(_ context.Context, target cnpgkube.Target) (contract.Ownership, error) {
					ownershipReads++
					if target.ClusterUID != publication.Resources.DatabaseClusterUID || target.DatabaseUID != publication.Resources.DatabaseUID ||
						!target.PublishedAt.Equal(publication.PublishedAt) {
						t.Fatal("metrics received an unrelated physical target")
					}
					if tc.changes == "metrics-failed" {
						return contract.Ownership{}, contract.ErrOwnership
					}
					now := time.Now().UTC()
					return contract.Ownership{ClusterID: target.ClusterID, ClusterName: target.ClusterName, ClusterUID: target.ClusterUID,
						DatabaseUID: target.DatabaseUID, PodName: target.ClusterName + "-1", PodUID: "00000000-0000-4000-8000-000000000027",
						Since: now.Add(-time.Minute), ObservedAt: now, FreshUntil: now.Add(time.Second)}, nil
				},
				readBinding: func(ctx context.Context, state dborderowner.ProviderOrderStatus) (nativeBindingObservation, error) {
					probes++
					if state.WAL != approval || state.Order.Publication == nil || state.Order.Accepted != accepted {
						t.Fatal("probe did not receive the confirmed publication and accepted order")
					}
					query := dbordereffect.OpenBaoBindingReadQuery{
						Order:  dborderowner.EffectOrder{Key: key, AttemptID: accepted.AttemptID, DecisionID: accepted.DecisionID},
						Target: dbordereffect.OpenBaoBindingTarget{Vault: publication.Vault, Binding: publication.Binding},
					}
					result := dbordereffect.OpenBaoBindingRead{
						Query: query, Version: "1", CurrentVersion: "1", Enrollment: publication.Enrollment,
						ValidUntil: evidenceUntil, MeasuredAt: time.Now().UTC(), PayloadDigest: payload, CredentialsVerified: true, PublishedMaterialDigest: material,
					}
					switch tc.changes {
					case "without-sql":
						result.CredentialsVerified = false
					case "wrong-digest":
						result.PayloadDigest = "sha256:" + strings.Repeat("b", 64)
					case "wrong-source-digest":
						result.PublishedMaterialDigest = "sha256:" + strings.Repeat("d", 64)
					case "wrong-generation":
						result.Enrollment.MountAccessor = "kv_foreign"
					case "wrong-order":
						result.Query.Order.Key.RequestID = "other"
					case "stale-sql":
						result.MeasuredAt = time.Unix(1, 0).UTC()
					case "new-workload":
						fixture.target.LiveWorkloadIdentity.ExpiresAt = timestamppb.New(time.Now().Add(time.Minute))
						fixture.target.LiveWorkloadIdentity.ClientId = "soc00000000000000005"
					}
					return nativeBindingObservation{OpenBaoBindingRead: result}, ctx.Err()
				},
			}

			switch tc.changes {
			case "unprovisioned", "unpublished", "stopped":
				snapshot.Order.Publication = nil
				snapshot.Stopped = tc.changes == "stopped"
				if tc.changes == "unprovisioned" {
					snapshot.Order.Resources = nil
				}
			case "no-sql-reader":
				reader.readBinding = nil
			case "foreign":
				basis.Address.EnvironmentID = "ien-00000000000000007"
			case "foreign-source":
				basis.SourceID = "db-" + strings.Repeat("b", 64)
			case "old-assignment":
				basis.AssignmentGeneration++
			case "old-spec":
				basis.Revision++
			case "bad-admission":
				snapshot.Order.Accepted.ProtectedTargetsDigest = ""
			}
			ctx := t.Context()
			metricsRequested := strings.HasPrefix(tc.changes, "metrics")
			if metricsRequested {
				ctx = dborderstatus.WithCNPGMetrics(ctx)
			}
			got, err := reader.read(ctx, basis)
			if (ownershipReads == 1) != metricsRequested || (got.CNPGMetrics != nil) != (tc.changes == "metrics") {
				t.Fatalf("ownership reads=%d, proof present=%t, returned error=%v", ownershipReads, got.CNPGMetrics != nil, err)
			}
			if !errors.Is(err, tc.want) || orderReads != tc.orderReads || probes != tc.probes {
				t.Fatalf("status %+v, error %v, order reads %d, probes %d", got, err, orderReads, probes)
			}
			if err != nil {
				if got != (dborderstatus.Observation{}) {
					t.Fatalf("returned evidence for a rejected read: %+v", got)
				}
				return
			}
			if got.Basis != basis || got.AdmissionDecisionID != admission.DecisionID || got.AdmissionRevision != admission.SpecRevision ||
				got.AdmissionAssignmentGeneration != admission.AssignmentGeneration || got.AdmissionSpecDigest != admission.SpecDigest ||
				got.Reason != tc.reason || got.SQLReachable != (tc.reason == dborderstatus.PostgreSQLReady) ||
				!dborderstatus.FreshWindow(got.ObservedAt, time.Now(), got.FreshUntil) ||
				(got.SQLReachable && !got.FreshUntil.Equal(evidenceUntil)) {
				t.Fatalf("lost or overstated confirmed facts: %+v", got)
			}
		})
	}
}

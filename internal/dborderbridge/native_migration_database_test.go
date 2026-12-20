// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderstatus"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestNativeMigrationReadsOneRegisteredLiveDatabase(t *testing.T) {
	cfg, draft := nativePlanFixture(t)
	plan, err := NewNativePlan(cfg)
	if err != nil {
		t.Fatal(err)
	}
	current, err := plan.CurrentPlan(t.Context(), draft.Order)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := dborderowner.CanonicalEffectPlanDigest(current)
	if err != nil {
		t.Fatal(err)
	}
	order, ns := draft.Order, cfg.CNPG.Profile.Namespace
	a := ns.Scope.Address
	id := databaseidentity.SourceID(ns.Scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID, order.Key.RequestID)
	stamp := time.Now().Add(-time.Minute).UTC().Truncate(time.Microsecond)
	version := databaseidentity.RegisteredVersion(stamp)
	user := "user:usr" + strings.Repeat("0", 16) + "1"
	leaf := "sha256:" + strings.Repeat("d", 64)
	source := "sha256:" + strings.Repeat("c", 64)
	basis := dborderstatus.Basis{InstallationID: ns.Scope.InstallationID, Address: a, SourceID: id, RequestID: order.Key.RequestID,
		Class: spec.DatabaseClassPostgresSmall, ControllerSubjectID: "service_account:sva00000000000000001",
		Revision: 5, SpecDigest: source, AssignmentGeneration: 6, ProtectedTargetsDigest: digest}
	resources := dborderowner.Resources{ClusterID: ns.ClusterID, NamespaceUID: ns.NamespaceUID, DatabaseClusterUID: nativePlanUID(11),
		DatabaseUID: nativePlanUID(12), RuntimeRoleUID: nativePlanUID(13)}
	for _, tc := range []struct {
		name  string
		reads int
		want  error
	}{
		{"confirmed", 1, nil}, {"other environment", 0, dborderowner.ErrDenied}, {"other database", 0, dborderowner.ErrDenied},
		{"workload identity", 0, dborderowner.ErrDenied}, {"grant absent", 0, dborderowner.ErrDenied}, {"grant lost", 1, dborderowner.ErrDenied},
		{"re-registered", 1, dborderowner.ErrDenied}, {"registration unavailable", 1, dborderowner.ErrUnavailable},
		{"wrong version", 0, dborderowner.ErrDenied}, {"closed", 1, dborderowner.ErrDenied}, {"wrong admission", 1, dborderowner.ErrDenied},
		{"changed plan", 1, dborderowner.ErrDenied}, {"missing WAL", 1, dborderowner.ErrDenied}, {"changed role", 1, dborderowner.ErrDenied},
		{"unpublished", 1, dborderowner.ErrDenied}, {"stale TLS", 1, dborderowner.ErrUnavailable}, {"no migration bootstrap", 1, dborderowner.ErrUnavailable},
		{"not ready", 1, dborderowner.ErrUnavailable}, {"stale observation", 1, dborderowner.ErrUnavailable},
		{"exact effect order", 1, nil}, {"different attempt", 1, dborderowner.ErrDenied},
		{"different decision", 1, dborderowner.ErrDenied}, {"revoked assignment", 0, dborderowner.ErrDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reads, checks, registration int
			var tlsExpiry, observed time.Time
			reader := nativeMigrationReader{namespace: ns,
				readAssignment: func(_ context.Context, key dborderowner.Key) (nativePublicationAssignment, time.Time, error) {
					if key != order.Key || tc.name == "revoked assignment" {
						return nativePublicationAssignment{}, time.Time{}, dborderowner.ErrNotFound
					}
					return nativePublicationAssignment{source: SourceOrder{Key: order.Key,
						Class: basis.Class, ControllerSubjectID: basis.ControllerSubjectID, SpecRevision: basis.Revision,
						SpecDigest: basis.SpecDigest, AssignmentGeneration: basis.AssignmentGeneration,
						ProtectedTargetsDigest: basis.ProtectedTargetsDigest}}, time.Now().Add(3 * time.Second), nil
				},
				check: func(_ context.Context, subject, object, relation string) (bool, error) {
					checks++
					if subject != user || object != "iori_database:"+id || relation != "v_migratedatabase" {
						t.Fatal("wrong Kaname migration check")
					}
					return tc.name != "grant absent" && !(tc.name == "grant lost" && checks == 2), nil
				},
				registered: func(_ context.Context, addr store.Address, sourceID string, at time.Time) (bool, error) {
					registration++
					if addr != a || sourceID != id || at != stamp {
						t.Fatal("checked another registration")
					}
					if tc.name == "registration unavailable" && registration == 2 {
						return false, errors.New("not available")
					}
					return tc.name != "re-registered" || registration < 2, nil
				},
				observe: func(_ context.Context, actual dborderstatus.Basis) (nativeOrderObservation, error) {
					reads++
					if actual != basis || checks != 1 || registration != 1 {
						t.Fatal("owner probe before exact IAM and enrollment checks")
					}
					now := time.Now().UTC()
					accepted := dborderowner.AcceptedOrder{Admission: dborderowner.Admission{Key: order.Key, AttemptID: order.AttemptID, DecisionID: order.DecisionID}}
					published := dborderowner.Publication{
						Key: order.Key, AttemptID: order.AttemptID, Resources: resources, SourceRevision: "1", SourceDigest: source,
						Enrollment: databaseidentity.OpenBaoEnrollment{Generation: bridgeAttempt, NamespaceID: "provider", MountAccessor: "kv_provider"},
						Binding: dborderowner.Binding{SourceID: id, LogicalVersion: "initial", Reference: workloaddelivery.Reference{
							Path: "kv/data/database/orders/" + id, Version: "1"}},
					}
					observed = now
					tlsExpiry = now.Add(5 * time.Minute)
					out := nativeOrderObservation{migrationPrimary: leaf, tlsValidUntil: tlsExpiry, Observation: dborderstatus.Observation{
						Basis: actual, SQLReachable: true, Reason: dborderstatus.PostgreSQLReady, ObservedAt: now, FreshUntil: now.Add(2 * time.Second), AdmissionDecisionID: order.DecisionID},
						snapshot: dborderowner.ProviderOrderStatus{WAL: store.WALApproval{Generation: 1}, BindingPayloadDigest: bridgeDigest,
							FrozenPlan: dborderowner.FrozenEffectPlan{Plan: current, Digest: digest},
							Order:      dborderowner.Order{Accepted: accepted, Resources: &resources, Publication: &published, ResourceEvidenceDigest: bridgeDigest}}}
					switch tc.name {
					case "stale observation":
						out.ObservedAt = stamp
					case "closed":
						out.snapshot.Stopped = true
					case "wrong admission":
						out.AdmissionDecisionID = nativePlanUID(17)
					case "changed plan":
						out.snapshot.FrozenPlan.Digest = source
					case "missing WAL":
						out.snapshot.WAL.Generation = 0
					case "changed role":
						published.Resources.RuntimeRoleUID = nativePlanUID(18)
					case "unpublished":
						out.snapshot.Order.Publication = nil
					case "stale TLS":
						out.tlsValidUntil = stamp
					case "no migration bootstrap":
						out.migrationPrimary = ""
					case "not ready":
						out.SQLReachable = false
					}
					return out, nil
				},
			}
			request, actor, v := basis, user, version
			switch tc.name {
			case "other environment":
				request.Address.EnvironmentID = "ien-00000000000000002"
			case "other database":
				request.RequestID = "other"
			case "workload identity":
				actor = "service_account:sva00000000000000001"
			case "wrong version":
				v = "initial"
			}
			var got NativeMigrationDatabaseObservation
			var err error
			switch tc.name {
			case "exact effect order", "revoked assignment":
				got, err = reader.readEffectOrder(t.Context(), actor, order, v)
			case "different attempt":
				foreign := order
				foreign.AttemptID = nativePlanUID(19)
				got, err = reader.readEffectOrder(t.Context(), actor, foreign, v)
			case "different decision":
				foreign := order
				foreign.DecisionID = nativePlanUID(20)
				got, err = reader.readEffectOrder(t.Context(), actor, foreign, v)
			default:
				got, err = reader.read(t.Context(), actor, request, v)
			}
			if !errors.Is(err, tc.want) || reads != tc.reads {
				t.Fatalf("read count %d, error %v", reads, err)
			}
			if err != nil {
				if got != (NativeMigrationDatabaseObservation{}) {
					t.Fatal("partial migration material escaped a failed read")
				}
				return
			}
			expected := dbordereffect.CNPGMigrationDatabase{Order: order, Namespace: ns, Resources: resources, SourceID: id, RegisteredVersion: version, SourceRevision: "1", SourceDigest: source, ProviderPlanDigest: digest}
			if checks != 2 || registration != 2 || got.Database != expected || got.ServerLeafDERSHA256 != leaf ||
				got.ValidUntil != tlsExpiry || !got.ObservedAt.Equal(observed) || !got.FreshUntil.Equal(observed.Add(2*time.Second)) {
				t.Fatal("the database lookup did not retain independent snapshot and TLS deadlines")
			}
		})
	}
}

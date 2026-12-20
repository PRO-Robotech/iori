// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestNativeCNPGMetricsRechecksWALTargetAndExporter(t *testing.T) {
	coordinator, fixture := newBridgeFixture(t)
	ctx := t.Context()
	result := fixture.reconcile(t, coordinator, nil)
	if result.Stage != PublishedStage {
		t.Fatalf("fixture stage %q", result.Stage)
	}
	orders, err := coordinator.Discover(ctx)
	if err != nil || len(orders) != 1 {
		t.Fatalf("fixture order = %v, %v", orders, err)
	}
	candidate := orders[0]
	accepted := fixture.order.Accepted
	order := dborderowner.EffectOrder{Key: accepted.Key, AttemptID: accepted.AttemptID, DecisionID: accepted.DecisionID}
	namespace := dbordereffect.NamespaceTarget{Scope: order.Key.Scope, ClusterID: fixture.resources.ClusterID, Namespace: "prt-cnpg", NamespaceUID: fixture.resources.NamespaceUID}
	target, err := dbordereffect.CNPGMaterialTargetForOrder(namespace, order)
	if err != nil {
		t.Fatal(err)
	}
	tlsUID := "00000000-0000-4000-8000-000000000018"
	ca := dbordereffect.CNPGAccountCAEnrollment{
		AccountID: order.Key.Scope.Address.AccountID, RootDERSHA256: bridgeDigest,
		CASecret: dbordereffect.CNPGMaterialItem{Name: "iori-cnpg-server-ca", UID: "00000000-0000-4000-8000-000000000019"},
		CASecretWriter: dbordereffect.WriterIdentity{Username: "system:serviceaccount:prt-openbao:openbao-platform-controller",
			UID: "00000000-0000-4000-8000-000000000020"},
		TLSSecretWriter: dbordereffect.WriterIdentity{Username: "system:serviceaccount:prt-cert-manager:cert-manager",
			UID: "00000000-0000-4000-8000-000000000021"},
	}
	trust, err := dbordereffect.CNPGAccountServerTrustCoordinates(dbordereffect.CNPGOrderPlanProfile{Namespace: namespace, AccountCA: ca}, order)
	if err != nil {
		t.Fatal(err)
	}
	trust.TLSSecret.UID = tlsUID
	cluster := dbordereffect.CreateTarget{NamespaceTarget: namespace, Name: target.ClusterName, Resource: "clusters", Kind: "Cluster"}
	clusterBody := func(uid string, tls, defaults bool) []byte {
		raw, err := json.Marshal(map[string]any{
			"apiVersion": "postgresql.cnpg.io/v1", "kind": "Cluster",
			"metadata": map[string]string{"namespace": cluster.Namespace, "name": cluster.Name, "uid": uid, "resourceVersion": "21"},
			"spec": map[string]any{"monitoring": map[string]any{"tls": map[string]bool{"enabled": tls}, "disableDefaultQueries": !defaults},
				"certificates": map[string]string{"serverCASecret": trust.CASecret.Name, "serverTLSSecret": trust.TLSSecret.Name}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	var permitTLS, observeTLS = true, true
	snapshot := dborderowner.ProviderOrderStatus{
		Order: fixture.order, FrozenPlan: dborderowner.FrozenEffectPlan{
			Plan: dborderowner.EffectPlan{Order: order}, Digest: bridgeDigest, FrozenAt: time.Now(),
		},
	}
	snapshot.WAL.Generation = 1
	var reads int
	source := nativeTenantMetricsSource{
		target: coordinator.target,
		readStatus: func(_ context.Context, key dborderowner.Key) (dborderowner.ProviderOrderStatus, error) {
			if key != order.Key {
				t.Fatal("incorrect immutable order requested")
			}
			return snapshot, nil
		},
		resolvePlan: func(_ context.Context, resolved dborderowner.EffectOrder) (dbordereffect.CNPGOrderPlan, dborderowner.EffectPlan, string, error) {
			if resolved != order {
				t.Fatal("wrong order selected for approved plan")
			}
			plan := dbordereffect.CNPGOrderPlan{ServerTrust: trust, MaterialTarget: target,
				Objects: []dbordereffect.CNPGCreateObject{{Operation: dborderowner.CreateCluster, Target: cluster,
					Object: clusterBody("", permitTLS, permitTLS)}, {}, {}, {}}}
			return plan, snapshot.FrozenPlan.Plan, bridgeDigest, nil
		},
		readCluster: func(_ context.Context, query dbordereffect.CNPGCreateItemQuery) (dbordereffect.CNPGCreateItemRead, error) {
			reads++
			if query.Target != cluster || query.UID != fixture.resources.DatabaseClusterUID {
				t.Fatal("found an unintended live Cluster target")
			}
			return dbordereffect.CNPGCreateItemRead{Target: cluster, Object: clusterBody(query.UID, observeTLS, true), MeasuredAt: time.Now()}, nil
		},
	}
	desired, err := source.read(ctx, candidate)
	if err != nil || desired == nil || desired.Target.ClusterUID != fixture.resources.DatabaseClusterUID {
		t.Fatalf("current metrics target = %v", err)
	}
	if err := desired.Confirm(ctx); err != nil || reads != 1 {
		t.Fatalf("confirmed metrics target = %v, reads=%d", err, reads)
	}
	snapshot.WAL.Generation++
	if err := desired.Confirm(ctx); !errors.Is(err, dborderowner.ErrConflict) {
		t.Fatalf("changed WAL authority = %v", err)
	}
	snapshot.WAL.Generation--
	observeTLS = false
	if err := desired.Confirm(ctx); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("changed exporter TLS = %v", err)
	}
	observeTLS = true
	fixture.target.Target.Generation++
	if err := desired.Confirm(ctx); !errors.Is(err, dborderowner.ErrConflict) {
		t.Fatalf("changed assignment = %v", err)
	}
	permitTLS = false
	if desired, err := source.read(ctx, candidate); err != nil || desired != nil {
		t.Fatalf("historical exporter disabled = %v, %v", desired, err)
	}
}

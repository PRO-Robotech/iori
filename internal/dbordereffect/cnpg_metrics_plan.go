// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"reflect"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

// CNPGTenantMetricsForPlan takes the exporter setting from the exact signed
// Cluster body selected for this order. Upgrading the installed profile
// therefore does not opt older accepted orders into monitoring.
func CNPGTenantMetricsForPlan(plan CNPGOrderPlan, resources dborderowner.Resources,
	order dborderowner.EffectOrder, readCluster ReadCNPGCreateItem,
) (CNPGTenantMetricsTarget, func(context.Context) error, error) {
	var empty CNPGTenantMetricsTarget
	if len(plan.Objects) != cnpgResourceCount || readCluster == nil {
		return empty, nil, dborderowner.ErrInvalid
	}
	cluster := plan.Objects[cnpgClusterIndex]
	actual := jsonObject(cluster.Object)
	spec, _ := actual["spec"].(map[string]any)
	monitoring, _ := spec["monitoring"].(map[string]any)
	tls, _ := monitoring["tls"].(map[string]any)
	if tls["enabled"] != true {
		return empty, nil, nil
	}
	namespace := cluster.Target.NamespaceTarget
	target := CNPGTenantMetricsTarget{Namespace: namespace, Order: order, ClusterUID: resources.DatabaseClusterUID}
	expected, err := target.object()
	certificates, _ := spec["certificates"].(map[string]any)
	trust := plan.ServerTrust
	if err != nil || cluster.Operation != dborderowner.CreateCluster || cluster.Target.Kind != "Cluster" ||
		cluster.Target.Resource != "clusters" || cluster.Target.Name != expected.Metadata.Name ||
		resources.ClusterID != namespace.ClusterID || resources.NamespaceUID != namespace.NamespaceUID ||
		plan.MaterialTarget.ClusterName != cluster.Target.Name || trust.CASecret.Name != "iori-cnpg-server-ca" ||
		!trust.CNPGAccountCAEnrollment.valid(namespace) || !trust.validTLSSecretUID(trust.TLSSecret.UID, namespace) ||
		trust.ServerDNS != cluster.Target.Name+"-rw.prt-cnpg.svc" ||
		certificates["serverCASecret"] != trust.CASecret.Name || certificates["serverTLSSecret"] != trust.TLSSecret.Name ||
		monitoring["disableDefaultQueries"] != false {
		return empty, nil, dborderowner.ErrDenied
	}
	return target, func(ctx context.Context) error {
		if ctx == nil || ctx.Err() != nil {
			return dborderowner.ErrUnavailable
		}
		started := time.Now()
		current, err := readCluster(ctx, CNPGCreateItemQuery{Target: cluster.Target, UID: target.ClusterUID})
		if err != nil || ctx.Err() != nil {
			return dborderowner.ErrUnavailable
		}
		uid, currentSpec, ok := nativeCNPGObject(jsonObject(current.Object), cluster.Target)
		if !ok || uid != target.ClusterUID || current.Target != cluster.Target ||
			current.MeasuredAt.Before(started) || current.MeasuredAt.After(time.Now()) ||
			!reflect.DeepEqual(currentSpec["monitoring"], monitoring) || !reflect.DeepEqual(currentSpec["certificates"], certificates) {
			return dborderowner.ErrDenied
		}
		return nil
	}, nil
}

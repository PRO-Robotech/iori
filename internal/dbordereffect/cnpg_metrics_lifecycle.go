// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

// NewCNPGTenantMetricsClusterAbsenceReader uses the existing independent
// CNPG item reader to confirm the loss of an exact Cluster lifetime. An
// authorization or transport failure is never a negative lookup.
func NewCNPGTenantMetricsClusterAbsenceReader(cfg CNPGTenantMetricsConfig, reader WriterIdentity,
	installation, clusterID, namespaceUID string,
) (func(context.Context, CNPGTenantMetricsTarget) (bool, error), error) {
	if !qualifiedCNPGActor(reader, "prt-cnpg") || !jwsv1.ValidID(installation) ||
		!jwsv1.ValidID(clusterID) || !jwsv1.ValidJTI(namespaceUID) {
		return nil, dborderowner.ErrInvalid
	}
	s, err := NewCNPGTenantMetricsScrapes(cfg)
	if err != nil {
		return nil, err
	}
	kube := cnpgReadClient{origin: s.origin, client: s.client}
	return func(ctx context.Context, target CNPGTenantMetricsTarget) (bool, error) {
		if ctx == nil || ctx.Err() != nil {
			return false, dborderowner.ErrUnavailable
		}
		ns := target.Namespace
		if ns.Scope.InstallationID != installation || ns.ClusterID != clusterID || ns.NamespaceUID != namespaceUID {
			return false, dborderowner.ErrDenied
		}
		object, err := target.object()
		if err != nil {
			return false, err
		}
		token, err := s.credentials(ctx)
		if err != nil || ctx.Err() != nil || len(token) > maxCNPGWriterBearerBytes || !cnpgWriterBearer.MatchString(token) ||
			!kube.confirmsIdentity(ctx, token, reader) || !kube.confirmsNamespace(ctx, token, ns) {
			return false, dborderowner.ErrUnavailable
		}
		name := object.Metadata.Name
		path := cnpgNativeAuditNamespacePath(ns.Namespace) + "clusters/" + name
		raw, status, err := s.exchangeWithToken(ctx, token, http.MethodGet, path, nil)
		if err != nil || !kube.confirmsNamespace(ctx, token, ns) {
			return false, dborderowner.ErrUnavailable
		}
		switch status {
		case http.StatusNotFound:
			if cnpgMetricsMissing(raw, name, cnpgGroup, "clusters") {
				return true, nil
			}
		case http.StatusOK:
			row := jsonObject(raw)
			meta, _ := row["metadata"].(map[string]any)
			uid, _ := meta["uid"].(string)
			version, _ := meta["resourceVersion"].(string)
			if row["apiVersion"] == cnpgGroup+"/"+cnpgVersion && row["kind"] == "Cluster" &&
				meta["namespace"] == ns.Namespace && meta["name"] == name && jwsv1.ValidJTI(uid) && jwsv1.ValidID(version) {
				if raw := meta["deletionTimestamp"]; raw != nil {
					stamp, _ := raw.(string)
					when, err := time.Parse(time.RFC3339Nano, stamp)
					if err != nil || when.IsZero() {
						return false, dborderowner.ErrUnavailable
					}
					return true, nil
				}
				return uid != target.ClusterUID, nil
			}
		}
		return false, dborderowner.ErrUnavailable
	}, nil
}

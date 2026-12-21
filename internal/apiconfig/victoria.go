// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/tls"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/appmetrics"
	"github.com/PRO-Robotech/iori/internal/cnpgmetrics"
	"github.com/PRO-Robotech/iori/internal/ingresslogs"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/observabilityhttp"
	"github.com/PRO-Robotech/iori/internal/observationregistry"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadusage"
)

const observationMount = "/var/run/iori/observations/"

type victoriaConfig struct {
	ClusterID   string `json:"clusterId"`
	CAFile      string `json:"caFile"`
	RegistryUID string `json:"configMapUid"`
	Database    bool   `json:"database,omitempty"`
}

func (v victoriaConfig) load(result *apiruntime.Config) error {
	if !jwsv1.ValidID(v.ClusterID) || (v.Database && result.DatabaseOrderStatus == nil) {
		return errors.New("invalid Victoria cluster, registry or order profile")
	}
	roots, err := LoadRoots(observationMount + "kube-ca.crt")
	if err != nil {
		return err
	}
	uid := kubeobserve.UID(v.RegistryUID)
	reader, err := kubeobserve.NewObservationRegistryClient(kubeobserve.RouteReferenceReaderConfig{
		Origin: "https://kubernetes.default.svc", RootCAs: roots,
		Credentials: effectTokenFile(observationMount+"token", true), Timeout: time.Second,
	}, uid)
	if err != nil {
		return err
	}
	resolve := resolveVictoriaTenant(uid, reader.Read)
	loadTLS := func() (*tls.Config, error) {
		roots, err := LoadRoots(v.CAFile)
		if err != nil {
			return nil, err
		}
		return &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}, nil
	}
	if result.ApplicationMetrics, err = appmetrics.NewVictoriaLogs(observabilityhttp.VictoriaStatsURL, v.ClusterID, loadTLS, resolve); err != nil {
		return err
	}
	if result.IngressLogs, err = ingresslogs.NewVictoriaLogs(v.ClusterID, loadTLS, resolve, false); err != nil {
		return err
	}
	if result.WorkloadLogs, err = ingresslogs.NewVictoriaLogs(v.ClusterID, loadTLS, resolve, true); err != nil {
		return err
	}
	result.WorkloadUsageCluster = v.ClusterID
	if result.WorkloadUsage, err = workloadusage.NewDirect(observabilityhttp.VictoriaExportURL, loadTLS, workloadusage.SourceCADvisor, v.ClusterID); err != nil {
		return err
	}
	if v.Database {
		result.DatabaseMetrics, err = cnpgmetrics.NewDirect(observabilityhttp.VictoriaExportURL, loadTLS, v.ClusterID)
	}
	return err
}

// Read only the installed registry after Iori has authorized the environment.
// Every selection rechecks the reservation. A failed read is never a search
// against a cached or default tenant.
func resolveVictoriaTenant(uid kubeobserve.UID, read func(context.Context) (kubeobserve.ObservationRegistryRecord, error)) observabilityhttp.TenantResolver {
	return func(ctx context.Context, address store.Address) (observationregistry.Tenant, bool, error) {
		record, err := read(ctx)
		if err != nil || record.UID != uid || record.ResourceVersion == "" || ctx.Err() != nil {
			return observationregistry.Tenant{}, false, observabilityhttp.ErrUnavailable
		}
		registry, err := observationregistry.Decode([]byte(record.JSON))
		if err != nil {
			return observationregistry.Tenant{}, false, err
		}
		return registry.LookupScopedTenant(address.AccountID, address.ProjectID, address.ApplicationID)
	}
}

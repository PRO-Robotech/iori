// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

// NativeJobActivationConfig gives the installed proxy's activation authority
// only the exact Kubernetes readback and PostgreSQL/WAL credentials it needs.
type NativeJobActivationConfig struct {
	InstallationID  string                   `json:"installationId"`
	ClusterID       string                   `json:"clusterId"`
	Kubernetes      workloadKubernetesReader `json:"kubernetes"`
	AdmissionCAFile string                   `json:"admissionCaFile"`
	PodCreatorUID   string                   `json:"podCreatorUid"`
	Database        Database                 `json:"database"`
	WAL             WALConfig                `json:"wal"`
	Timeout         Duration                 `json:"timeout"`
}

// OpenNativeJobActivation is for the existing proxy. Each Activate call must
// also supply the exact live placement authority for this namespace.
func OpenNativeJobActivation(ctx context.Context, cfg NativeJobActivationConfig) (*jobledger.JobActivationPostgres, error) {
	budget := cfg.Timeout.Value()
	if ctx == nil || ctx.Err() != nil || cfg.InstallationID != "iori-mvp" || cfg.ClusterID != "iori-kind" || budget <= 0 || budget > 15*time.Second ||
		!validMaterialPath(cfg.AdmissionCAFile) || cfg.AdmissionCAFile == cfg.Kubernetes.CAFile ||
		cfg.Database.DSNFile == cfg.Kubernetes.ReadTokenFile {
		return nil, errors.New("native Job admission activation requires the installed Kind authorities and separate credentials")
	}
	ca, err := readMaterial(cfg.AdmissionCAFile, maxCertificateSize, false)
	if err != nil {
		return nil, errors.New("could not read the installed Job admission CA")
	}
	if !validMaterialPath(cfg.Kubernetes.ReadTokenFile) || !exactHTTPSOrigin(cfg.Kubernetes.Origin) {
		return nil, errors.New("native Job admission activation requires a pinned Kubernetes reader")
	}
	roots, err := LoadRoots(cfg.Kubernetes.CAFile)
	if err != nil {
		return nil, err
	}
	coverage, err := kubeobserve.NewNativeJobAdmissionCoverage(kubeobserve.NativeJobAdmissionCoverageConfig{
		Kubernetes: kubeobserve.ProfileIdentityConfig{ClusterID: cfg.ClusterID, Origin: cfg.Kubernetes.Origin,
			RootCAs: roots, Credentials: effectTokenFile(cfg.Kubernetes.ReadTokenFile, true), Timeout: min(budget, 3*time.Second)},
		InstallationID: cfg.InstallationID, ServiceNamespace: "prt-iori", ServiceName: "iori-controller-native-create",
		CABundle: ca, CreatorUID: kubeobserve.UID(cfg.PodCreatorUID),
	})
	if err != nil {
		return nil, err
	}
	database, err := cfg.Database.Load()
	if err != nil {
		return nil, err
	}
	conn := database.ConnConfig
	if conn.Password != "" || len(conn.Fallbacks) != 0 || conn.TLSConfig == nil || len(conn.TLSConfig.Certificates) != 1 ||
		conn.TLSConfig.Certificates[0].PrivateKey == nil {
		return nil, errors.New("native Job activation requires its single hostname-verified PostgreSQL mTLS endpoint")
	}
	wal, err := cfg.WAL.load(cfg.InstallationID)
	if err != nil {
		return nil, err
	}
	startup, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	return jobledger.OpenJobActivationPostgres(startup, database, wal, coverage, budget)
}

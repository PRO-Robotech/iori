// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

type databaseClientsConfig struct {
	TemplateIdentity     string              `json:"templateIdentity,omitempty"`
	Origin               string              `json:"origin"`
	CAFile               string              `json:"caFile"`
	TokenFile            string              `json:"tokenFile"`
	Namespace            string              `json:"namespace"`
	Cluster              string              `json:"cluster"`
	NodeName             string              `json:"nodeName"`
	Admission            string              `json:"admission"`
	InstallationID       string              `json:"installationId"`
	IntakeFile           string              `json:"intakeFile"`
	Clients              []map[string]string `json:"clients"`
	QualificationCapture bool                `json:"qualificationCapture,omitempty"`
	MigrationIssuer      bool                `json:"migrationIssuer,omitempty"`
}

// ConfigureKindDatabaseClients checks or opens the exact installed SQL policy.
func ConfigureKindDatabaseClients(ctx context.Context, path string, open bool) error {
	ctx, cancel := context.WithTimeout(ctx, genesisDeadline)
	defer cancel()

	config, err := readGenesisJSON[databaseClientsConfig](path)
	if err != nil {
		return errors.New("Kind PostgreSQL client policy configuration is invalid")
	}
	genesis := genesisConfig{
		Origin: config.Origin, CAFile: config.CAFile, TokenFile: config.TokenFile,
		Namespace: config.Namespace, Cluster: config.Cluster, NodeName: config.NodeName,
		Admission: config.Admission, InstallationID: config.InstallationID, IntakeFile: config.IntakeFile,
		TemplateIdentity: config.TemplateIdentity, OwnerWorkload: kubeobserve.KindWALGenesisProxy,
	}
	admission, err := genesis.kubernetesAdmission(genesisIntake{})
	if err != nil {
		return err
	}
	var intake genesisIntake
	if open && config.TemplateIdentity != "" {
		intake, err = genesis.openIntake(ctx, admission, false)
	} else {
		intake, err = genesis.pinnedIntake()
	}
	if err != nil {
		return err
	}
	admission.UID = intake.AdmissionUID
	policy := kubeobserve.KindDatabaseClientsConfig{
		Admission: admission, Closed: intake.closedAdmission(), IntakeIdentity: intake.Identity,
		ClusterName: intake.Cluster, Clients: config.Clients, TemplateIdentity: config.TemplateIdentity,
		ClusterUID: intake.ClusterUID, NodeName: config.NodeName,
		QualificationCapture: config.QualificationCapture,
		MigrationIssuer:      config.MigrationIssuer,
	}
	// An open attempt issues at most one CAS. If its outcome is uncertain,
	// Kubernetes restarts the init container and it checks the stored policy.
	if open {
		return kubeobserve.EnsureKindDatabaseClients(ctx, policy, true)
	}
	poll := time.NewTicker(genesisRetry)
	defer poll.Stop()
	for {
		err = kubeobserve.EnsureKindDatabaseClients(ctx, policy, false)
		if err == nil || errors.Is(err, kubeobserve.ErrInvalidConfig) || errors.Is(err, kubeobserve.ErrInvalidResponse) {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("Kind PostgreSQL client policy not confirmed: %w", err)
		case <-poll.C:
		}
	}
}

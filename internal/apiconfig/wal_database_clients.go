// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

const kindDatabaseClientsPath = "/var/run/iori/database-clients/config.json"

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

// Only the WAL controller holds the intake and the Kubernetes credentials.
func reconcileKindDatabaseClients(ctx context.Context, pinned genesisIntake) error {
	config, err := readGenesisJSON[databaseClientsConfig](kindDatabaseClientsPath)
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
	if config.TemplateIdentity != "" {
		intake, err = genesis.openIntake(ctx, admission, false)
	} else {
		intake, err = genesis.pinnedIntake()
	}
	if err != nil {
		return err
	}
	if pinned != intake {
		return errors.New("PostgreSQL client policy does not match the WAL installation")
	}
	admission.UID = intake.AdmissionUID
	policy := kubeobserve.KindDatabaseClientsConfig{
		Admission: admission, Closed: intake.closedAdmission(), IntakeIdentity: intake.Identity,
		ClusterName: intake.Cluster, Clients: config.Clients, TemplateIdentity: config.TemplateIdentity,
		ClusterUID: intake.ClusterUID, NodeName: config.NodeName,
		QualificationCapture: config.QualificationCapture,
		MigrationIssuer:      config.MigrationIssuer,
	}
	return kubeobserve.EnsureKindDatabaseClients(ctx, policy)
}

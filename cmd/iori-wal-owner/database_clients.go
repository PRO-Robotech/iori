// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

type databaseClientsConfig struct {
	Origin         string              `json:"origin"`
	CAFile         string              `json:"caFile"`
	TokenFile      string              `json:"tokenFile"`
	Namespace      string              `json:"namespace"`
	Cluster        string              `json:"cluster"`
	NodeName       string              `json:"nodeName"`
	Admission      string              `json:"admission"`
	InstallationID string              `json:"installationId"`
	IntakeFile     string              `json:"intakeFile"`
	Clients        []map[string]string `json:"clients"`
}

func runDatabaseClients(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	const usage = "usage: iori-wal-owner database-clients --config PATH [--open]"
	flags := flag.NewFlagSet("database-clients", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "path to the protected Kind client policy configuration")
	open := flags.Bool("open", false, "open the policy after WAL genesis")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(stdout, usage)
		return 0
	} else if err != nil || *path == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	ctx, cancel := context.WithTimeout(ctx, genesisDeadline)
	defer cancel()
	if err := configureDatabaseClients(ctx, *path, *open); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintln(stdout, "Kind PostgreSQL client policy confirmed")
	return 0
}

func configureDatabaseClients(ctx context.Context, path string, open bool) error {
	config, err := readGenesisJSON[databaseClientsConfig](path)
	if err != nil {
		return errors.New("Kind PostgreSQL client policy configuration is invalid")
	}
	genesis := genesisConfig{
		Origin: config.Origin, CAFile: config.CAFile, TokenFile: config.TokenFile,
		Namespace: config.Namespace, Cluster: config.Cluster, NodeName: config.NodeName,
		Admission: config.Admission, InstallationID: config.InstallationID, IntakeFile: config.IntakeFile,
		OwnerWorkload: kubeobserve.KindWALGenesisProxy,
	}
	intake, err := genesis.pinnedIntake()
	if err != nil {
		return err
	}
	admission, err := genesis.kubernetesAdmission(intake)
	if err != nil {
		return err
	}
	policy := kubeobserve.KindDatabaseClientsConfig{
		Admission: admission, Closed: intake.closedAdmission(), IntakeIdentity: intake.Identity,
		ClusterName: intake.Cluster, Clients: config.Clients,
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

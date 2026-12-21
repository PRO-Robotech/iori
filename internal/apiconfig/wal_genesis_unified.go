// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/walgenesis"
)

func (c genesisConfig) openIntake(ctx context.Context, admission kubeobserve.WALAdmissionConfig, prepare bool) (genesisIntake, error) {
	if c.TemplateIdentity == "" {
		return c.pinnedIntake()
	}
	if c.OwnerWorkload != kubeobserve.KindWALGenesisProxy || c.NodeName == "" || c.Cluster != "iori-postgres" {
		return genesisIntake{}, walgenesis.ErrUnproven
	}
	var build func(context.Context, kubeobserve.ClosedWALBootstrap) (kubeobserve.KindWALIntake, error)
	if prepare {
		build = func(ctx context.Context, closed kubeobserve.ClosedWALBootstrap) (kubeobserve.KindWALIntake, error) {
			clusterUID, err := kubeobserve.ReadInitialKindWALGenesisCluster(ctx, c.inventoryConfig(admission, genesisIntake{}))
			if err != nil {
				return kubeobserve.KindWALIntake{}, err
			}
			return c.freshIntake(closed, clusterUID)
		}
	}
	record, err := kubeobserve.ReadKindWALIntake(ctx, admission, c.TemplateIdentity, build)
	if err != nil {
		return genesisIntake{}, fmt.Errorf("WAL genesis original installation intake unavailable: %w", err)
	}
	intake, err := decodeGenesisJSON[genesisIntake]([]byte(record.JSON))
	if err != nil || record.AdmissionUID != intake.AdmissionUID || string(record.AdmissionVersion) != intake.AdmissionResourceVersion ||
		record.Identity != intake.Identity {
		return genesisIntake{}, walgenesis.ErrUnproven
	}
	return c.validateIntake(intake)
}

func (c genesisConfig) freshIntake(closed kubeobserve.ClosedWALBootstrap, clusterUID string) (kubeobserve.KindWALIntake, error) {
	var nonce [sha256.Size]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return kubeobserve.KindWALIntake{}, walgenesis.ErrUnproven
	}
	data := genesisIntakeData{
		Version: 1, Profile: genesisProfile, InstallationID: c.InstallationID, Namespace: c.Namespace,
		Cluster: c.Cluster, ClusterUID: clusterUID, Admission: c.Admission, AdmissionUID: closed.UID,
		AdmissionResourceVersion: string(closed.ResourceVersion), Nonce: hex.EncodeToString(nonce[:]), OwnerWorkload: c.OwnerWorkload,
	}
	input, err := json.Marshal(data)
	if err != nil {
		return kubeobserve.KindWALIntake{}, walgenesis.ErrUnproven
	}
	canonical, err := jcs.Transform(input)
	if err != nil {
		return kubeobserve.KindWALIntake{}, walgenesis.ErrUnproven
	}
	intake, err := c.validateIntake(genesisIntake{genesisIntakeData: data, Identity: genesisDigest(canonical)})
	if err != nil {
		return kubeobserve.KindWALIntake{}, err
	}
	raw, err := json.Marshal(intake)
	if err != nil {
		return kubeobserve.KindWALIntake{}, walgenesis.ErrUnproven
	}
	return kubeobserve.KindWALIntake{JSON: string(raw), AdmissionUID: intake.AdmissionUID,
		AdmissionVersion: closed.ResourceVersion, Identity: intake.Identity}, nil
}

func (c genesisConfig) inventoryConfig(admission kubeobserve.WALAdmissionConfig, intake genesisIntake) kubeobserve.KindWALGenesisInventoryConfig {
	identity := intake.Identity
	if c.TemplateIdentity != "" {
		identity = c.TemplateIdentity
	}
	return kubeobserve.KindWALGenesisInventoryConfig{
		Origin: c.Origin, RootCAs: admission.RootCAs, Credentials: admission.Credentials, Timeout: genesisKubeBudget,
		IntakeIdentity: identity, Namespace: c.Namespace, ClusterName: c.Cluster, NodeName: c.NodeName,
		ClusterUID: intake.ClusterUID, OwnerWorkload: c.OwnerWorkload, UnifiedInstallation: c.TemplateIdentity != "",
		AssignmentController: c.AssignmentController,
	}
}

func (c genesisConfig) verifyPublished(ctx context.Context, cfg kubeobserve.WALAdmissionConfig, intake genesisIntake,
	closed kubeobserve.ClosedWALBootstrap,
) (kubeobserve.ResourceVersion, error) {
	if c.TemplateIdentity == "" {
		return kubeobserve.VerifyPublishedKindWALGenesis(ctx, cfg, closed, intake.Identity)
	}
	placement, version, err := kubeobserve.ReadPublishedKindWALPlacement(ctx, cfg, closed, intake.Identity, c.TemplateIdentity)
	if err != nil {
		return "", err
	}
	if placement.Topology.ClusterName != c.Cluster || placement.Topology.ClusterUID != intake.ClusterUID ||
		placement.Placement.NodeName != c.NodeName {
		return "", walgenesis.ErrUnproven
	}
	return version, nil
}

type walOwnerKindInstallation struct {
	TemplateIdentity string `json:"templateIdentity"`
	Cluster          string `json:"cluster"`
	NodeName         string `json:"nodeName"`
}

func (c walOwnerConfiguration) validateKindWALPlacement() error {
	if c.Postgres == nil {
		return errors.New("missing Kind WAL observation profile")
	}
	_, primaryOK := c.Postgres.Peers["primary"]
	_, standbyOK := c.Postgres.Peers["standby"]
	if c.Profile != walauthority.ProfileKindSingleNode || c.Quorum != nil || c.Kubernetes == nil || c.Kubernetes.UID != "" ||
		c.KindInstallation == nil || c.KindInstallation.TemplateIdentity == "" || c.Postgres.CNPG != nil || c.Postgres.KindPlacement != nil ||
		len(c.Postgres.Peers) != 2 || !primaryOK || !standbyOK {
		return errors.New("invalid unified Kind WAL owner configuration")
	}
	return nil
}

func (c *walOwnerConfiguration) loadKindWALPlacement(ctx context.Context) error {
	kube := *c.Kubernetes
	kind := c.KindInstallation
	genesis := genesisConfig{
		Origin: kube.Origin, CAFile: kube.CAFile, TokenFile: kube.TokenFile,
		Namespace: kube.Namespace, Admission: kube.Name, Cluster: kind.Cluster, NodeName: kind.NodeName,
		InstallationID: c.InstallationID, TemplateIdentity: kind.TemplateIdentity, OwnerWorkload: kubeobserve.KindWALGenesisProxy,
		AssignmentController: c.expectedIntake != nil,
	}
	ctx, cancel := context.WithTimeout(ctx, genesisKubeBudget)
	defer cancel()
	admission, err := genesis.kubernetesAdmission(genesisIntake{})
	if err != nil {
		return err
	}
	intake, err := genesis.openIntake(ctx, admission, false)
	if err != nil {
		return err
	}
	if c.expectedIntake != nil && *c.expectedIntake != intake {
		return errors.New("WAL observation no longer matches the controller's confirmed installation")
	}
	admission.UID = intake.AdmissionUID
	placement, _, err := kubeobserve.ReadPublishedKindWALPlacement(ctx, admission, intake.closedAdmission(), intake.Identity, kind.TemplateIdentity)
	if err != nil || placement.Topology.ClusterName != kind.Cluster || placement.Topology.ClusterUID != intake.ClusterUID ||
		placement.Placement.NodeName != kind.NodeName {
		return errors.New("original Kind WAL placement is unavailable")
	}
	reader, err := kubeobserve.NewWALAdmissionReader(admission)
	if err != nil {
		return err
	}
	defer reader.Close()
	if _, _, err := reader.ResolveKindCNPGTopology(ctx, placement.Topology, placement.Placement); err != nil {
		return errors.New("current Kind topology does not confirm the original WAL placement")
	}
	kube.UID = intake.AdmissionUID
	c.Kubernetes = &kube
	c.Postgres.CNPG = &placement.Topology
	c.Postgres.KindPlacement = &placement.Placement
	c.Postgres.Peers = map[string]walPeer{
		string(placement.Topology.Primary.PeerIdentity): c.Postgres.Peers["primary"],
		string(placement.Topology.Standby.PeerIdentity): c.Postgres.Peers["standby"],
	}
	return nil
}

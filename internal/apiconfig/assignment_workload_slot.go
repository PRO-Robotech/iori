// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/assignmentcontroller"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

type assignmentControllerInitialSlot struct {
	TargetID          string            `json:"targetId"`
	ClusterID         string            `json:"clusterId"`
	NamespaceUID      kubeobserve.UID   `json:"namespaceUid"`
	ServiceAccountUID kubeobserve.UID   `json:"serviceAccountUid"`
	DeploymentName    string            `json:"deploymentName"`
	SelectorLabels    map[string]string `json:"selectorLabels"`
	DormantImage      string            `json:"dormantImage"`
}

func (cfg assignmentControllerInitialSlot) load(address fenceproof.Address, federation *assignmentControllerFederation,
	timeout time.Duration, credential kubeobserve.CredentialProvider,
) (*assignmentcontroller.InitialWorkloadSlot, error) {
	if federation == nil {
		return nil, errors.New("initial workload slot requires the federated controller's projected Kubernetes identity")
	}
	kube := federation.Kubernetes
	roots, err := LoadRoots(kube.CAFile)
	if err != nil {
		return nil, err
	}
	if credential == nil {
		credential, err = WALGenesisTokenFile(kube.TokenFile)
		if err != nil {
			return nil, err
		}
	}
	creator, err := kubeobserve.NewWorkloadSlotCreator(kubeobserve.WorkloadSlotCreatorConfig{
		Config: kubeobserve.Config{Origin: kube.Origin, RootCAs: roots, Namespace: address.AccountID,
			MatchLabels: cfg.SelectorLabels, Credentials: credential, Timeout: timeout},
		ClusterID: cfg.ClusterID, AccountID: address.AccountID, ApplicationID: address.ApplicationID,
		DeploymentName: cfg.DeploymentName, NamespaceUID: cfg.NamespaceUID, ServiceAccountUID: cfg.ServiceAccountUID,
		DormantImage: cfg.DormantImage,
	})
	if err != nil {
		return nil, err
	}
	return &assignmentcontroller.InitialWorkloadSlot{TargetID: cfg.TargetID, Creator: creator}, nil
}

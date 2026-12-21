// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

// The projected credential and read-only Metadata volume are mounted only
// into the infrastructure controller. An ordinary Kind installation uses
// native CREATE witnesses and never opens the optional audit source.
func openControllerPodReaders(audit *scopedPodAudit, readers deliveryReaderGrants, origin, ca, token, path string) (scopedPodReaders, error) {
	if audit == nil {
		return nil, nil
	}
	roots, err := LoadRoots(ca)
	if err != nil {
		return nil, err
	}
	out := make(scopedPodReaders)
	for key, grant := range readers {
		d := grant.Deployment
		if d == nil {
			continue
		}
		events, err := workloadobservation.NewMetadataAuditFile(path, audit.WebhookName, grant.Account, audit.PodCreator)
		if err != nil {
			return nil, err
		}
		kube := kubeobserve.PodProvenanceConfig{
			Config: kubeobserve.Config{Origin: origin, RootCAs: roots, Namespace: grant.Account, MatchLabels: d.Selector,
				Credentials: effectTokenFile(token, true), Timeout: workloadFactLifetime},
			NamespaceUID: kubeobserve.UID(grant.NamespaceUID),
			Deployment: &kubeobserve.DeploymentProvenancePin{Name: d.Name, UID: kubeobserve.UID(d.UID),
				ServiceAccountName: grant.Application, ServiceAccountUID: kubeobserve.UID(grant.ServiceAccountUID)},
		}
		reader, err := workloadfederation.NewDeploymentPodObserver(kube, events, audit.WebhookName, audit.PodCreator)
		if err != nil {
			return nil, err
		}
		out[key] = reader
	}
	return out, nil
}

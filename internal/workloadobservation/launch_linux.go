// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package workloadobservation joins protected workload plans to live instances.
package workloadobservation

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

var ErrLaunchUnavailable = errors.New("approved workload launch could not be verified")

// Launch is a point observation of an admitted Pod and its live, exact app
// attempt. It is not a workload readiness interval or a published snapshot.
type Launch struct {
	PodIdentity kubeobserve.AdmittedPodProvenance
	Runtime     kubeobserve.RuntimeLaunchObservation
}

// ObserveLaunch joins a trusted audit event and active plan to native evidence.
// pins are selected by the installed policy for the approved OCI descriptor
// and launcher carrier. Use only a provenance reader pinned to the Deployment.
func ObserveLaunch(ctx context.Context, renderer *deploymentrender.Renderer, pods *kubeobserve.PodProvenanceReader,
	node *kubeobserve.RuntimeManifestReader, key workloadfence.Key, target *ioriv1.ControllerTarget,
	plan *effectreadback.WorkloadPlan, query kubeobserve.PodCreateAuditQuery, trustedAuditEvent []byte,
	pins kubeobserve.ExpectedExecutableDigests,
) (Launch, error) {
	approved, err := renderer.RenderApprovedLaunch(ctx, key, target, plan)
	if err != nil {
		return Launch{}, err
	}
	return observeApprovedLaunch(ctx, approved, pods, node, key, plan, query, trustedAuditEvent, pins)
}

func observeApprovedLaunch(ctx context.Context, approved *deploymentrender.ApprovedLaunch, pods *kubeobserve.PodProvenanceReader,
	node *kubeobserve.RuntimeManifestReader, key workloadfence.Key, plan *effectreadback.WorkloadPlan,
	query kubeobserve.PodCreateAuditQuery, trustedAuditEvent []byte, pins kubeobserve.ExpectedExecutableDigests,
) (Launch, error) {
	scope := node.RuntimeScope()
	if pods == nil || scope.InstallationID != key.InstallationID || scope.ClusterID != plan.ClusterID ||
		query.ServiceAccountName != key.Address.ApplicationID ||
		string(query.ServiceAccountUID) != plan.ServiceAccountUID {
		return Launch{}, ErrLaunchUnavailable
	}
	first, err := pods.VerifyAdmittedLaunch(ctx, query, trustedAuditEvent, approved.VerifyPod)
	if err != nil || !approved.IsDeployment(first.Deployment.Name, string(first.Deployment.UID)) || first.Pod.Namespace != key.Address.AccountID ||
		string(first.NamespaceUID) != plan.NamespaceUID {
		return Launch{}, ErrLaunchUnavailable
	}
	if err := pods.CheckNode(ctx, first.Pod.NodeName, kubeobserve.UID(scope.NodeUID)); err != nil {
		return Launch{}, ErrLaunchUnavailable
	}
	repository, manifest, config := approved.OCI()
	fact, err := node.ObserveLaunch(ctx, first.Pod, first.NamespaceUID, "app", kubeobserve.ExpectedImageConfig{
		Repository: repository, ManifestDigest: manifest, ConfigDigest: config,
	}, pins)
	if err != nil || fact.Exec.Key.Scope != scope {
		return Launch{}, ErrLaunchUnavailable
	}
	query.ResourceVersion = first.Pod.ResourceVersion
	last, err := pods.VerifyAdmittedLaunch(ctx, query, trustedAuditEvent, approved.VerifyPod)
	if err != nil || ctx.Err() != nil || last.Pod.UID != first.Pod.UID || last.Pod.ResourceVersion != first.Pod.ResourceVersion ||
		last.NamespaceUID != first.NamespaceUID || last.ServiceAccountUID != first.ServiceAccountUID ||
		last.Deployment != first.Deployment || last.Controller != first.Controller ||
		last.AuditID != first.AuditID || last.TemplateDigest != first.TemplateDigest {
		return Launch{}, ErrLaunchUnavailable
	}
	if err := pods.CheckNode(ctx, last.Pod.NodeName, kubeobserve.UID(scope.NodeUID)); err != nil {
		return Launch{}, ErrLaunchUnavailable
	}
	return Launch{PodIdentity: last, Runtime: fact}, nil
}

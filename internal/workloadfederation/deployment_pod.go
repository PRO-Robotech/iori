// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"context"
	"errors"
	"maps"
	"slices"

	"github.com/PRO-Robotech/corelib/validate/nameform"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// DeploymentPodObserver joins the installed Kubernetes reads with one trusted
// source of Pod CREATE evidence.
type DeploymentPodObserver struct {
	namespace        string
	namespaceUID     kubeobserve.UID
	matchLabels      map[string]string
	deployment       kubeobserve.DeploymentProvenancePin
	list             *kubeobserve.Reader
	pods             *kubeobserve.PodProvenanceReader
	audit            PodCreateAuditReader
	selector         *kubeobserve.MetadataPodCreateSelector
	webhook, creator string
	witness          *DeploymentPodWitnessConfig
}

func NewDeploymentPodObserver(kube kubeobserve.PodProvenanceConfig, audit PodCreateAuditReader, webhook, creator string) (*DeploymentPodObserver, error) {
	if !installedApprovalReaders(audit) {
		return nil, ErrApprovalUnavailable
	}
	observer, err := newDeploymentPodObserver(kube)
	if err != nil {
		return nil, err
	}
	selector, err := kubeobserve.NewMetadataPodCreateSelector(webhook, kube.Namespace, creator)
	if err != nil {
		return nil, ErrApprovalUnavailable
	}
	observer.audit, observer.selector, observer.webhook, observer.creator = audit, selector, webhook, creator
	return observer, nil
}

func newDeploymentPodObserver(kube kubeobserve.PodProvenanceConfig) (*DeploymentPodObserver, error) {
	observer, err := newDeploymentPodIdentity(kube)
	if err != nil {
		return nil, err
	}
	list, err := kubeobserve.New(kube.Config)
	if err != nil {
		return nil, ErrApprovalUnavailable
	}
	pods, err := kubeobserve.NewPodProvenanceReader(kube)
	if err != nil || !pods.SameCollection(list) {
		return nil, ErrApprovalUnavailable
	}
	observer.list, observer.pods = list, pods
	return observer, nil
}

func newDeploymentPodIdentity(kube kubeobserve.PodProvenanceConfig) (*DeploymentPodObserver, error) {
	if kube.Deployment == nil || !jwsv1.ValidJTI(string(kube.NamespaceUID)) ||
		!jwsv1.ValidApplicationID(kube.Deployment.ServiceAccountName) ||
		!jwsv1.ValidJTI(string(kube.Deployment.ServiceAccountUID)) ||
		!jwsv1.ValidJTI(string(kube.Deployment.UID)) {
		return nil, ErrApprovalUnavailable
	}
	return &DeploymentPodObserver{namespace: kube.Namespace, namespaceUID: kube.NamespaceUID, deployment: *kube.Deployment,
		matchLabels: maps.Clone(kube.MatchLabels)}, nil
}

func validRemotePodObservationConfig(cfg kubeobserve.Config) bool {
	return nameform.OK(cfg.Namespace) && len(cfg.MatchLabels) != 0 &&
		cfg.Origin == "" && cfg.RootCAs == nil && cfg.Credentials == nil && cfg.Timeout == 0
}

// MatchesLaunch checks that the renderer selected this exact collection and
// Deployment. The broker also checks it before beginning projection reads.
func (o *DeploymentPodObserver) MatchesLaunch(approved *deploymentrender.ApprovedLaunch) bool {
	return o != nil && maps.Equal(o.matchLabels, approved.SelectorLabels()) &&
		approved.IsDeployment(o.deployment.Name, string(o.deployment.UID))
}

// Observe checks the current Pod selected from the installed collection
// against its authentic CREATE event and the independently rendered launch.
// A missing or mismatched Pod returns nil. An uncertain read returns an error.
func (o *DeploymentPodObserver) Observe(ctx context.Context, query ApprovalQuery, approved *deploymentrender.ApprovedLaunch,
) (*kubeobserve.AdmittedPodProvenance, error) {
	if ctx == nil || ctx.Err() != nil || !o.MatchesLaunch(approved) {
		return nil, ErrApprovalUnavailable
	}
	approval, err := approved.PodObservationApproval()
	if err != nil {
		return nil, ErrApprovalUnavailable
	}
	repository, manifest, _ := approved.OCI()
	return o.ObserveApproved(ctx, query.PodName, query.PodUID, repository+"@"+manifest, approval)
}

// ObserveApproved checks the Pod against the installed collection, its authentic
// CREATE event and the independently approved launch shape. The caller must
// authenticate the source of the approval and bind it to this Deployment slot.
func (o *DeploymentPodObserver) ObserveApproved(ctx context.Context, podName, podUID, applicationImage string,
	approval deploymentrender.PodObservationApproval,
) (*kubeobserve.AdmittedPodProvenance, error) {
	if o == nil || ctx == nil || ctx.Err() != nil || o.audit == nil || o.selector == nil || o.list == nil || o.pods == nil ||
		!approval.ValidFor(o.namespace, o.deployment.ServiceAccountName, applicationImage) {
		return nil, ErrApprovalUnavailable
	}
	if !validReviewDNS(podName) || !jwsv1.ValidJTI(podUID) {
		return nil, nil
	}
	population, err := o.list.List(ctx)
	if err != nil || ctx.Err() != nil {
		return nil, ErrApprovalUnavailable
	}
	uid := kubeobserve.UID(podUID)
	index := slices.IndexFunc(population.Pods, func(p kubeobserve.Pod) bool { return p.Name == podName && p.UID == uid })
	if index < 0 {
		return nil, nil
	}
	pod := population.Pods[index]
	if pod.DeletionTimestamp != nil || pod.ServiceAccountName != o.deployment.ServiceAccountName {
		return nil, nil
	}
	index = slices.IndexFunc(pod.OwnerReferences, func(owner kubeobserve.OwnerReference) bool { return owner.Controller })
	if index < 0 {
		return nil, nil
	}
	owner := pod.OwnerReferences[index]
	if owner.APIVersion != "apps/v1" || owner.Kind != "ReplicaSet" || !validReviewDNS(owner.Name) || !jwsv1.ValidJTI(string(owner.UID)) {
		return nil, nil
	}
	event, err := o.audit.ReadPodCreateAudit(ctx, uid)
	defer clear(event)
	if err != nil || ctx.Err() != nil {
		return nil, ErrApprovalUnavailable
	}
	if len(event) == 0 {
		return nil, nil
	}
	matched, err := o.selector.Matches(event, uid)
	if err != nil {
		return nil, ErrApprovalUnavailable
	}
	if !matched {
		return nil, nil
	}
	birth, err := o.pods.VerifyAdmittedLaunch(ctx, kubeobserve.PodCreateAuditQuery{
		WebhookName: o.webhook, Creator: o.creator,
		PodProvenanceQuery: kubeobserve.PodProvenanceQuery{Name: podName, UID: uid, Owner: owner,
			ServiceAccountName: o.deployment.ServiceAccountName, ServiceAccountUID: o.deployment.ServiceAccountUID},
	}, event, approval.VerifyPod)
	if ctx.Err() != nil {
		return nil, ErrApprovalUnavailable
	}
	if errors.Is(err, kubeobserve.ErrPodProvenanceMismatch) || errors.Is(err, kubeobserve.ErrPodShapeMismatch) ||
		errors.Is(err, kubeobserve.ErrInvalidPodCreateAudit) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrApprovalUnavailable
	}
	if birth.Pod.Namespace != o.namespace || birth.NamespaceUID != o.namespaceUID ||
		birth.ServiceAccountUID != o.deployment.ServiceAccountUID || birth.Deployment.Name != o.deployment.Name || birth.Deployment.UID != o.deployment.UID ||
		!jwsv1.ValidJTI(birth.AuditID) || !workloaddelivery.ValidMaterialDigest(birth.TemplateDigest) {
		return nil, nil
	}
	return &birth, nil
}

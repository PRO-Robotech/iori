// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

type ordinaryObservationSource interface {
	workloadobservation.OrdinaryDeploymentSource
	CandidateUIDs(context.Context) ([]kubeobserve.UID, error)
}

type installedDeploymentSource struct {
	client         *workloadObservationClient
	deployment     workloadFactDeployment
	serviceAccount kubeobserve.UID
}

func (c *workloadObservationClient) bind(key workloadfence.Key, object workloadfence.Object, account kubeobserve.UID) (*installedDeploymentSource, error) {
	d := workloadFactDeployment{Address: key.Address, NamespaceUID: object.NamespaceUID, DeploymentUID: object.UID}
	wantKey, wantObject := (workloadFactRequest{Scope: c.scope, Deployment: &d}).objects()
	if key != wantKey || object != wantObject {
		return nil, workloadfence.ErrDenied
	}
	return &installedDeploymentSource{client: c, deployment: d, serviceAccount: account}, nil
}

func (r *installedDeploymentSource) Matches(cluster, namespace string, nsUID kubeobserve.UID, pin kubeobserve.DeploymentProvenancePin, labels map[string]string) bool {
	d := r.deployment
	return cluster == r.client.scope.Cluster && namespace == d.Address.AccountID && nsUID == kubeobserve.UID(d.NamespaceUID) &&
		pin.UID == kubeobserve.UID(d.DeploymentUID) && pin.Name == d.Address.EnvironmentID &&
		pin.ServiceAccountName == d.Address.ApplicationID && pin.ServiceAccountUID == r.serviceAccount &&
		len(labels) == 1 && labels["iori.pro-robotech.io/environment-id"] == d.Address.EnvironmentID
}

func (r *installedDeploymentSource) VerifyDeliveryMaterial(ctx context.Context, expected kubeobserve.ProfileIdentityQuery, digest string) (bool, error) {
	selection := &workloadCollectionRequest{ServiceAccountUID: r.serviceAccount, MaterialDigest: digest}
	q := workloadFactRequest{Scope: r.client.scope, Deployment: &r.deployment, Collection: selection}
	if digest == "" || expected != q.profileIdentity() {
		return false, workloadfence.ErrDenied
	}
	out, err := r.client.read(ctx, &r.deployment, selection)
	if err != nil {
		return false, err
	}
	return *out.Collection.MaterialMatches, nil
}

func (r *installedDeploymentSource) CandidateUIDs(ctx context.Context) ([]kubeobserve.UID, error) {
	out, err := r.client.read(ctx, &r.deployment, &workloadCollectionRequest{ServiceAccountUID: r.serviceAccount, Candidates: true})
	if err != nil {
		return nil, err
	}
	return out.Collection.Candidates, nil
}

func (r *installedDeploymentSource) ProvePodCollectionUnchanged(ctx context.Context, from, through kubeobserve.ResourceVersion) error {
	_, err := r.client.read(ctx, &r.deployment, &workloadCollectionRequest{ServiceAccountUID: r.serviceAccount,
		Watch: &workloadContinuityQuery{From: from, Through: through}})
	return err
}

func (r *installedDeploymentSource) ObserveApproved(ctx context.Context, query kubeobserve.RoutedDeploymentQuery,
	launch *deploymentrender.ApprovedLaunch,
) (kubeobserve.OrdinaryDeploymentFacts, error) {
	var empty kubeobserve.OrdinaryDeploymentFacts
	if !launch.IsDeployment(r.deployment.Address.EnvironmentID, r.deployment.DeploymentUID) ||
		query.Ordinary == nil || query.AllowZeroReady || query.Ordinary.VerifyImageConfig == nil {
		return empty, workloadfence.ErrDenied
	}
	approval, err := launch.PodObservationApproval()
	if err != nil {
		return empty, err
	}
	digest, err := kubeobserve.OrdinaryTemplateDigest(query.Ordinary.RenderedTemplate)
	if err != nil {
		return empty, err
	}
	observation := &workloadCohortQuery{Approval: approval, ManifestReference: query.ManifestReference, CommandMarker: query.CommandMarker,
		Annotations: query.Annotations, Replicas: query.Replicas, AllowUnprobedWorker: query.Ordinary.AllowUnprobedWorker, TemplateSHA256: digest}
	workloadobservation.MarkOrdinaryProofStep(ctx, "controller_deployment_observation")
	p, err := r.client.read(ctx, &r.deployment, &workloadCollectionRequest{ServiceAccountUID: r.serviceAccount, Observe: observation})
	if err != nil {
		return empty, err
	}
	out, verify := p.Collection, query.Ordinary.VerifyImageConfig
	if (out.ApplicationConfig != "" && !verify(query.ManifestReference, out.ApplicationConfig)) ||
		(out.CarrierConfig != "" && !verify(approval.CarrierImage(), out.CarrierConfig)) || ctx.Err() != nil {
		return empty, workloadfence.ErrUnavailable
	}
	return *out.Observation, nil
}

func (c *workloadObservationClient) verifyDrain(ctx context.Context, key workloadfence.Key, expected workloadfence.ObjectState, template []byte) error {
	r, err := c.bind(key, expected.Object, "")
	if err != nil {
		return err
	}
	digest, err := kubeobserve.OrdinaryTemplateDigest(template)
	if err != nil {
		return err
	}
	_, err = c.read(ctx, &r.deployment, &workloadCollectionRequest{Drain: &workloadDrainQuery{
		Gate: expected.Gate, Command: expected.Command, TemplateSHA256: digest,
	}})
	return err
}

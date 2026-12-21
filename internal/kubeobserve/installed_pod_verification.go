// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

// VerifyInstalledDeploymentPod checks an authenticated CREATE seal and the
// approved launch using the installed Deployment's Kubernetes connection.
func (r *ProfileIdentityReader) VerifyInstalledDeploymentPod(ctx context.Context, key workloadfence.Key, object workloadfence.Object,
	query PodProvenanceQuery, verify func(json.RawMessage) error,
) (bool, error) {
	if ctx == nil {
		return false, ErrInvalidConfig
	}
	bound, err := r.BindOrdinaryDeployment(key, object, query.ServiceAccountUID)
	if err != nil {
		return false, err
	}
	_, err = bound.provenance.VerifyPersistedDeploymentPod(ctx, query, verify)
	return installedPodVerified(ctx, err)
}

// VerifyInstalledJobPod checks a registered CREATE seal and the approved
// launch using the installed Namespace and ServiceAccount lifetimes.
func (r *ProfileIdentityReader) VerifyInstalledJobPod(ctx context.Context, identity ProfileIdentityQuery, environment string,
	query PodProvenanceQuery, verify func(json.RawMessage) error,
) (bool, error) {
	if r == nil || r.http == nil || ctx == nil {
		return false, ErrInvalidConfig
	}
	if !r.validIdentityQuery(identity) || !jwsv1.ValidApplicationID(identity.ApplicationID) ||
		!jwsv1.ValidJTI(string(identity.NamespaceUID)) || identity.NamespaceUID == identity.ServiceAccountUID {
		return false, ErrInvalidProfileIdentityQuery
	}
	if !jwsv1.ValidEnvironmentID(environment) || query.ServiceAccountName != identity.ApplicationID ||
		query.ServiceAccountUID != identity.ServiceAccountUID {
		return false, ErrInvalidPodProvenanceQuery
	}
	pods := PodProvenanceReader{namespacedReader: namespacedReader{
		origin: r.origin, http: r.http, namespace: identity.AccountID, namespaceUID: identity.NamespaceUID,
		matchLabels: map[string]string{installationWorkloadEnvironmentLabel: environment},
		credentials: r.credentials, timeout: r.timeout,
	}}
	_, err := pods.VerifyRegisteredJobLaunch(ctx, query, verify)
	return installedPodVerified(ctx, err)
}

func installedPodVerified(ctx context.Context, err error) (bool, error) {
	switch {
	case ctx.Err() != nil:
		return false, unavailable(ctx)
	case err == nil:
		return true, nil
	case errors.Is(err, errParentResourceVersionChanged):
		return false, err
	case errors.Is(err, ErrPodProvenanceMismatch), errors.Is(err, ErrPodShapeMismatch):
		return false, nil
	default:
		return false, err
	}
}

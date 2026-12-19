// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

const databaseInfrastructureNamespace = "prt-cnpg"

type databaseInstallationIdentity interface {
	CheckNamespace(context.Context, string, string, kubeobserve.UID) error
	CheckServiceAccount(context.Context, string, string, kubeobserve.UID) error
}

// Kubernetes assigns the writer UID when Helm creates the controller's
// ServiceAccount. Verify it in the API, bracketed by live reads of the exact
// infrastructure namespace lifetime pinned by Helm before this release.
func (w *loadedAssignmentInstallationWorkload) openCNPGInstallationAdmission(ctx context.Context, installation string, identities databaseInstallationIdentity) (*dbordereffect.CNPGInstallationAdmission, error) {
	target, writer, err := w.confirmCNPGInstallationWriter(ctx, installation, identities)
	if err != nil {
		return nil, err
	}
	admission, err := dbordereffect.NewCNPGInstallationAdmission(target, writer)
	if err != nil {
		return nil, err
	}
	w.databaseAdmissionWriter = writer
	return admission, nil
}

func (w *loadedAssignmentInstallationWorkload) confirmCNPGInstallationWriter(ctx context.Context, installation string,
	identities databaseInstallationIdentity,
) (dbordereffect.NamespaceTarget, dbordereffect.WriterIdentity, error) {
	var noTarget dbordereffect.NamespaceTarget
	var noWriter dbordereffect.WriterIdentity
	if w.config.DatabaseOrderRegistry == nil || w.effectCredential == nil || identities == nil || ctx == nil || ctx.Err() != nil {
		return noTarget, noWriter, dborderowner.ErrInvalid
	}
	target := dbordereffect.NamespaceTarget{
		Scope: dborderowner.Scope{InstallationID: installation}, ClusterID: w.config.ClusterID,
		Namespace: databaseInfrastructureNamespace, NamespaceUID: w.config.DatabaseOrderRegistry.InfraNamespaceUID,
	}
	actor, _, err := w.assignmentDatabaseWriterActor(ctx)
	if err != nil {
		return noTarget, noWriter, err
	}
	namespaceCurrent := func() bool {
		return ctx.Err() == nil && identities.CheckNamespace(ctx, target.ClusterID, target.Namespace, kubeobserve.UID(target.NamespaceUID)) == nil
	}
	if !namespaceCurrent() || identities.CheckServiceAccount(ctx, actor.Namespace, actor.ServiceAccount, kubeobserve.UID(actor.UID)) != nil ||
		!namespaceCurrent() || ctx.Err() != nil {
		return noTarget, noWriter, errors.New("could not confirm the CNPG infrastructure namespace and controller ServiceAccount lifetimes")
	}
	return target, dbordereffect.WriterIdentity{Username: actor.Username, UID: actor.UID}, nil
}

// The projected credential stays inside the installation owner. Its
// Kubernetes signature is checked by the pinned API during each operation.
func (w *loadedAssignmentInstallationWorkload) assignmentDatabaseWriterActor(ctx context.Context) (kubeobserve.PreparedWorkloadCreateActor, string, error) {
	var none kubeobserve.PreparedWorkloadCreateActor
	if w == nil || w.effectCredential == nil || ctx == nil || ctx.Err() != nil {
		return none, "", dborderowner.ErrUnavailable
	}
	token, err := w.effectCredential(ctx)
	if err != nil || ctx.Err() != nil {
		return none, "", dborderowner.ErrUnavailable
	}
	actor, err := kubeobserve.ManagedHTTPSProjectedWriter(token)
	scope := w.tokenScope
	if err != nil || scope.namespace != "prt-iori" || scope.serviceAccount != "iori-controller" ||
		actor.Username != scope.writerUsername() || actor.PodUID != scope.podUID || actor.PodName != scope.podName {
		return none, "", dborderowner.ErrDenied
	}
	return actor, token, nil
}

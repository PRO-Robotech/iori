// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"context"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/issuercontrol"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/managedroute"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type issuerTargetReader interface {
	ReadInstallationManagedHTTPSTarget(context.Context, service.VaultWorkloadInstallation, store.Address, string) (*ioriv1.ControllerTarget, error)
}

var _ issuerTargetReader = (*service.Service)(nil)

// The only sources for a new intent are an authorized, current declaration or
// a durable withdrawal. Missing observations never authorize retirement.
func (a *managedIssuerAuthority) desired(ctx context.Context, slot store.ManagedIssuerSlot, previous *store.ManagedIssuerRecord,
) (*issuercontrol.AssignmentIntent, error) {
	r := a.projection
	if ctx.Err() != nil || slot != a.slot(slot.Address) || slot.Address.AccountID == r.config.Installation.ControllerHomeAccountID {
		return nil, issuercontrol.ErrInvalidAssignment
	}
	var original issuercontrol.AssignmentIntent
	if previous != nil {
		var err error
		original, err = a.decode(*previous)
		if err != nil || previous.Slot != slot {
			return nil, issuercontrol.ErrInvalidAssignment
		}
		// Once committed, the retirement of this exact lifetime is durable.
		// Later declarations wait for it to finish before a new ensure can
		// occupy the slot. Never transfer the old UID to a replacement.
		if original.Action == issuercontrol.AssignmentRetire && !previous.Completed {
			return &original, nil
		}
	}
	deletion, err := a.repo.ReadEnvironmentDeletionIntent(ctx, slot.Address)
	if err != nil || ctx.Err() != nil {
		return nil, issuercontrol.ErrInvalidAssignment
	}
	if deletion != nil {
		if previous == nil || previous.Completed && original.Action == issuercontrol.AssignmentRetire {
			return nil, nil
		}
		if deletion.Address != slot.Address || deletion.Generation != previous.Generation || deletion.Revision < previous.Revision ||
			!ids.IsValid(deletion.OperationID, "ior") || deletion.PreparedAt.IsZero() || deletion.SourceVersion.IsZero() {
			return nil, issuercontrol.ErrInvalidAssignment
		}
		return retireManagedIssuer(original, previous.IssuerUID, deletion.OperationID, deletion.Revision)
	}

	reader, ok := r.assignments.(issuerTargetReader)
	if !ok {
		return nil, issuercontrol.ErrInvalidAssignment
	}
	read := func() (*ioriv1.ControllerTarget, error) {
		return reader.ReadInstallationManagedHTTPSTarget(ctx, r.config.Installation, slot.Address, slot.ComponentID)
	}
	target, err := read()
	if err != nil || ctx.Err() != nil {
		return nil, issuercontrol.ErrInvalidAssignment
	}
	if target == nil {
		return nil, nil
	}
	current := target.GetCurrent()
	summary := target.GetTarget()
	version := kubeobserve.ManagedHTTPSRevision{Generation: summary.GetGeneration(), Revision: summary.GetRevision(), TargetsDigest: target.GetProtectedTargetsDigest()}
	if _, err := controllertarget.ManagedHTTPSBasePolicy(target, workloadfence.Pair(version)); err != nil {
		return nil, err
	}
	component, err := controllertarget.ManagedHTTPSComponent(target, current.GetSpecDigest(), slot.ComponentID)
	if err != nil {
		return nil, err
	}
	automatic := managedroute.Automatic(component)
	if automatic && component.GetSuspended() || !automatic && (previous == nil || original.Action == issuercontrol.AssignmentRetire) {
		return nil, nil
	}
	proof, err := r.verifyApplicationTarget(ctx, slot.Address, target)
	if err != nil || proof == nil || ctx.Err() != nil {
		return nil, issuercontrol.ErrInvalidAssignment
	}
	// Repeat the complete authority selection after the independent reads.
	closeTarget, err := read()
	if err != nil || !proto.Equal(target, closeTarget) || ctx.Err() != nil {
		return nil, issuercontrol.ErrInvalidAssignment
	}
	deletion, err = a.repo.ReadEnvironmentDeletionIntent(ctx, slot.Address)
	if err != nil || deletion != nil || ctx.Err() != nil || !time.Now().Add(issuercontrol.AssignmentPermitLifetime).Before(target.GetLiveWorkloadIdentity().GetExpiresAt().AsTime()) {
		return nil, issuercontrol.ErrInvalidAssignment
	}
	address := slot.Address
	deployment := workloadfence.Object{ClusterID: r.cluster, Namespace: address.AccountID, Name: address.EnvironmentID,
		UID: proof.DeploymentUID, NamespaceUID: proof.Identity.NamespaceUID}
	account := kubeobserve.UID(proof.Identity.ServiceAccountUID)
	if previous != nil && original.Action == issuercontrol.AssignmentEnsure &&
		(original.Target.Deployment != deployment || original.Target.ServiceAccountUID != account) {
		return nil, issuercontrol.ErrInvalidAssignment
	}
	if !automatic {
		if version.Generation != original.Revision.Generation || version.Revision <= original.Revision.Revision ||
			version.TargetsDigest != original.Revision.TargetsDigest {
			return nil, issuercontrol.ErrInvalidAssignment
		}
		return retireManagedIssuer(original, previous.IssuerUID, "declaration-"+strings.TrimPrefix(current.GetSpecDigest(), "sha256:"), version.Revision)
	}
	if component.GetContainerPort() < 1 || component.GetContainerPort() > 65535 {
		return nil, issuercontrol.ErrInvalidAssignment
	}
	return &issuercontrol.AssignmentIntent{
		InstallationID: slot.InstallationID, ClusterID: r.cluster, Action: issuercontrol.AssignmentEnsure, SpecDigest: current.GetSpecDigest(),
		Revision: version, Target: kubeobserve.ManagedHTTPSTarget{
			Address: kubeobserve.RouteReferenceAddress(address), ComponentID: slot.ComponentID, Deployment: deployment,
			ServiceAccountUID: account, Port: uint16(component.GetContainerPort()), ProbePath: component.GetReadinessProbe().GetPath(),
			Selector: map[string]string{"iori.pro-robotech.io/environment-id": address.EnvironmentID},
		},
	}, nil
}

func retireManagedIssuer(original issuercontrol.AssignmentIntent, uid, id string, revision int64) (*issuercontrol.AssignmentIntent, error) {
	if original.Action != issuercontrol.AssignmentEnsure || uid == "" || revision <= 0 {
		return nil, issuercontrol.ErrInvalidAssignment
	}
	original.Ref = issuercontrol.AssignmentRef{}
	original.Action = issuercontrol.AssignmentRetire
	original.Retirement = &issuercontrol.AssignmentRetirement{ID: id, Epoch: uint64(revision), OldIssuerUID: uid}
	return &original, nil
}

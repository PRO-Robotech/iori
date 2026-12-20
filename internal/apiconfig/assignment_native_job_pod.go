// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/jobadmission"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jobplatform"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func (r installedNativeJobRuntime) podAdmission() (http.Handler, error) {
	return launchadmission.NewNativeJobPodAdmission(r.config.embedded.effect.Render.CarrierImage, r.creatorUID,
		r.resolveNativeJobPod, nativeJobPodRegistrar(r))
}

func (r installedNativeJobRuntime) readNativePodJob(ctx context.Context, namespace, serviceAccount, name, uid string,
) (*jobledger.Entry, kubeobserve.ProfileIdentityQuery, error) {
	identity, err := r.provisioner.ReadConfirmed(ctx, namespace, serviceAccount)
	if err != nil {
		return nil, kubeobserve.ProfileIdentityQuery{}, err
	}
	slot := jobledger.Slot{ClusterID: identity.ClusterID, Namespace: namespace, NamespaceUID: string(identity.NamespaceUID), Name: name}
	run, err := r.ledger.ReadSlot(ctx, slot)
	if err != nil {
		return nil, kubeobserve.ProfileIdentityQuery{}, err
	}
	if run == nil || !r.ownsJob(run.Ticket) || run.Ticket.Scope.Address.ApplicationID != serviceAccount ||
		run.State != jobledger.Created || run.FenceClaimed || run.Object != (jobledger.Physical{UID: uid, Kind: jobledger.PhysicalRun}) ||
		(!run.HasBaseAdmission() && !run.HasTrustedAdmission()) || !run.Admission.Fresh(time.Now()) {
		return nil, kubeobserve.ProfileIdentityQuery{}, jobledger.ErrDenied
	}
	activation, err := r.ledger.ReadOpenActivation(ctx, run.Admission.Gate)
	if err != nil || activation != run.Admission.ActivationBundleDigest {
		return nil, kubeobserve.ProfileIdentityQuery{}, jobledger.ErrStale
	}
	return run, identity, nil
}

func (r installedNativeJobRuntime) resolveNativeJobPod(ctx context.Context, q launchadmission.NativeJobPodQuery) (*launchadmission.DirectApproval, error) {
	run, identity, err := r.readNativePodJob(ctx, q.Namespace, q.ServiceAccount, q.JobName, q.JobUID)
	if err != nil {
		return nil, err
	}
	ticket := run.Ticket
	if ticket.Key.Address.EnvironmentID != q.EnvironmentID || strconv.FormatInt(ticket.Pair.Generation, 10) != q.AssignmentGeneration ||
		strconv.FormatInt(ticket.Pair.Revision, 10) != q.Revision {
		return nil, jobledger.ErrDenied
	}
	labels := map[string]string{assignmentWorkloadEnvironmentLabel: q.EnvironmentID}
	backend, err := r.backend(q.Namespace, identity.NamespaceUID, labels)
	if err != nil {
		return nil, err
	}
	native, err := backend.ReadRunTemplate(ctx, ticket, q.JobUID)
	if err != nil {
		return nil, err
	}
	switch {
	case run.Admission.ActivationBundleDigest != "":
		err = r.readPlans.VerifyActivatedRunTemplate(ctx, *run, native)
	case run.Admission.Trusted():
		err = r.readPlans.VerifyTrustedRunTemplate(ctx, *run, native)
	default:
		err = r.readPlans.VerifyRunTemplate(ctx, ticket, native)
	}
	if err != nil {
		return nil, err
	}
	plans, err := jobplatform.NewNativeJobAdmissionPlanClient(jobplatform.ProtectedJobDeliveryClientConfig{Owner: r.planOwner,
		Scope: ticket.Scope, ControllerID: ticket.ControllerID, ComponentID: ticket.Key.ComponentID})
	if err != nil {
		return nil, err
	}
	defer plans.Close()
	approval, err := plans.ReadCurrentJobDelivery(ctx)
	if err != nil {
		return nil, err
	}
	expected := jobledger.ActiveRunQuery{Gate: run.Admission.Gate, Key: ticket.Key, Slot: ticket.Slot,
		DefinitionDigest: ticket.DefinitionDigest, ChangeDigest: ticket.ChangeDigest}
	if approval == nil || approval.Profile == nil || approval.Profile.DirectDelivery == nil ||
		approval.Run != expected || approval.ImageDigest != ticket.ImageDigest ||
		approval.Profile.ProfileID != q.ProfileID || approval.Profile.ProfileDigest != q.ProfileDigest ||
		approval.Profile.LaunchPlanDigest != q.LaunchPlanDigest || approval.Profile.ServiceAccountUID != string(identity.ServiceAccountUID) {
		return nil, jobledger.ErrDenied
	}
	direct := approval.Profile.DirectDelivery
	material, err := r.kubernetes.ReadDeliveryMaterial(ctx, identity, direct.ConfigMap)
	if err != nil || workloaddelivery.ProtectedMaterialDigest(material.Config, material.OwnerCA) != direct.MaterialDigest {
		return nil, jobledger.ErrUnavailable
	}
	render := r.config.embedded.effect.Render
	verifier, err := deploymentrender.NewSealedJobPodVerifier(deploymentrender.JobPodRuntime{CarrierImage: render.CarrierImage,
		RuntimeClassName: render.RuntimeClassName, PodCreator: kubeobserve.NativeJobPodCreator, PodCreatorUID: r.creatorUID,
		RunAsUser: int64(render.RunAsUser), RunAsGroup: int64(render.RunAsGroup), Labels: labels})
	if err != nil {
		return nil, err
	}
	verified, err := verifier.Open(approval.Run, approval.Profile, approval.PodTemplate, approval.ImageDigest, approval.ManifestDigest)
	if err != nil {
		return nil, err
	}
	lastGate, err := r.ledger.ReadOpenActivation(ctx, run.Admission.Gate)
	if err != nil || lastGate != run.Admission.ActivationBundleDigest || ctx.Err() != nil {
		return nil, jobledger.ErrStale
	}
	directApproval := verified.DirectApproval()
	return &directApproval, nil
}

type nativeJobPodRegistrar installedNativeJobRuntime

func (r nativeJobPodRegistrar) RegisterJobPod(ctx context.Context, candidate launchadmission.JobPodRegistration) error {
	runtime := installedNativeJobRuntime(r)
	run, identity, err := runtime.readNativePodJob(ctx, candidate.Namespace, candidate.ServiceAccount, candidate.JobName, candidate.JobUID)
	if err != nil {
		return err
	}
	activation, err := runtime.ledger.ReadNativePodAdmission(ctx, candidate.Namespace, string(identity.NamespaceUID))
	if err != nil || activation == nil || activation.Admission.CreatorUID != candidate.CreatorUID ||
		activation.Admission.CreatorName != candidate.Creator || candidate.CreatorUID != runtime.creatorUID {
		return jobledger.ErrUnavailable
	}
	labels := map[string]string{assignmentWorkloadEnvironmentLabel: run.Ticket.Key.Address.EnvironmentID}
	native, err := runtime.backend(candidate.Namespace, identity.NamespaceUID, labels)
	if err != nil {
		return err
	}
	owner, err := jobadmission.NewPodRegistrationOwner(jobadmission.PodRegistrationConfig{
		Scope: run.Ticket.Scope, ClusterID: identity.ClusterID, NamespaceUID: string(identity.NamespaceUID),
		ControllerID: runtime.controller, ActivationID: activation.ID, AdmissionProfileDigest: activation.Admission.ProfileDigest,
	}, runtime.ledger, native, runtime.readPlans)
	if err != nil {
		return err
	}
	return owner.RegisterJobPod(ctx, candidate)
}

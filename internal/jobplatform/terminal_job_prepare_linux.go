// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobplatform

import (
	"context"
	"strconv"

	"github.com/PRO-Robotech/iori/internal/jobissuance"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

// TerminalJobPrepareVerifier joins the retained Pod's CRI exit, guarded exec
// and Prepare receipt to its original approval. Complete inventory and drain
// are the responsibility of the terminal owner.
type TerminalJobPrepareVerifier struct {
	runtime        TerminalJobRuntimeObserver
	execs          kubeobserve.TerminalContainerExecHistory
	receipts       IssuanceReceiptConfirmer
	vaultNamespace string
	stopHistory    TerminalJobStopHistory
}

// TerminalJobRuntimeObserver is pinned to the node serving the retained Pod.
type TerminalJobRuntimeObserver interface {
	Observe(context.Context, kubeobserve.Pod, kubeobserve.UID) (kubeobserve.TerminalJobRuntimeObservation, error)
}

type IssuanceReceiptConfirmer interface {
	ConfirmReceipt(context.Context, jobissuance.ReceiptLookup) (jobissuance.Receipt, error)
}

// TerminalJobStopHistory reads the protected Stop journal of the same node
// whose CRI corroborated the application exit.
type TerminalJobStopHistory func(context.Context, kubeobserve.JobPodCgroupKey) (kubeobserve.JobPodCgroupStopSample, error)

// TerminalJobPrepareConfirmation is evidence for one observed container
// attempt and its exact Prepare. The optional Stop is a historical sample
// for that sandbox. Complete lifetime inventory and fencing are separate.
type TerminalJobPrepareConfirmation struct {
	Runtime kubeobserve.TerminalJobRuntimeObservation
	Receipt jobissuance.Receipt
	Stop    *kubeobserve.JobPodCgroupStopSample
}

func NewTerminalJobPrepareVerifier(runtime TerminalJobRuntimeObserver, execs kubeobserve.TerminalContainerExecHistory,
	receipts IssuanceReceiptConfirmer, vaultNamespace string, stopHistory TerminalJobStopHistory,
) (*TerminalJobPrepareVerifier, error) {
	if runtime == nil || execs == nil || receipts == nil {
		return nil, jobledger.ErrInvalid
	}
	return &TerminalJobPrepareVerifier{
		runtime: runtime, execs: execs, receipts: receipts, vaultNamespace: vaultNamespace, stopHistory: stopHistory,
	}, nil
}

// Confirm derives the attempt key from the native runtime before reading the
// guarded CREATE, exec and Prepare marker for that same container.
func (v *TerminalJobPrepareVerifier) Confirm(ctx context.Context, lineage *TerminalJobLineage) (TerminalJobPrepareConfirmation, error) {
	if v == nil || ctx == nil || ctx.Err() != nil || lineage == nil || lineage.Profile == nil ||
		lineage.Profile.DirectDelivery == nil || lineage.Launch == nil {
		return TerminalJobPrepareConfirmation{}, jobledger.ErrUnavailable
	}
	ticket, pod, profile := lineage.Ticket, lineage.Birth.Pod, lineage.Profile
	bindings, ok := profile.DeliveryBindings()
	if !ok {
		return TerminalJobPrepareConfirmation{}, jobledger.ErrUnavailable
	}
	native, err := v.runtime.Observe(ctx, pod, lineage.Birth.NamespaceUID)
	if err != nil || ctx.Err() != nil || !matchesTerminalJobContainer(lineage, native) {
		return TerminalJobPrepareConfirmation{}, jobledger.ErrUnavailable
	}
	proof, err := v.execs.ReadTerminalContainerExec(ctx, native.Key)
	if err != nil || ctx.Err() != nil || proof.JobUID != lineage.Job.UID ||
		proof.Birth.Key != native.Key || proof.Exec.Key != native.Key ||
		!matchesTerminalJobBirth(lineage, native, proof.Birth) {
		return TerminalJobPrepareConfirmation{}, jobledger.ErrUnavailable
	}

	address := ticket.Scope.Address
	scope := workloaddelivery.Scope{InstallationID: ticket.Scope.InstallationID, ClusterID: ticket.Slot.ClusterID,
		AccountID: address.AccountID, ProjectID: address.ProjectID, ApplicationID: address.ApplicationID,
		EnvironmentID: address.EnvironmentID, ComponentID: ticket.Key.ComponentID, NamespaceUID: ticket.Slot.NamespaceUID,
		ServiceAccountUID: profile.ServiceAccountUID, ProfileID: profile.ProfileID, ProfileDigest: profile.ProfileDigest,
		LaunchPlanDigest: profile.LaunchPlanDigest, VaultNamespace: v.vaultNamespace,
		AssignmentGeneration: strconv.FormatInt(ticket.Pair.Generation, 10), Revision: strconv.FormatInt(ticket.Pair.Revision, 10)}
	expectedPod := workloaddelivery.PrepareQuery{PodName: pod.Name, PodUID: string(pod.UID), ProfileID: profile.ProfileID,
		LaunchPlanDigest: profile.LaunchPlanDigest, MaterialDigest: profile.DirectDelivery.MaterialDigest}
	marker := proof.Prepare.Marker
	if !scope.Valid() || marker.Version != workloaddelivery.PrepareWireVersion ||
		marker.Pod != expectedPod || !workloaddelivery.ValidMaterialDigest(marker.ReceiptDigest) {
		return TerminalJobPrepareConfirmation{}, jobledger.ErrUnavailable
	}
	authorizationID := lineage.Birth.AuditID
	if enrolled := lineage.NativeAdmission; enrolled != nil {
		if authorizationID != "" || enrolled.PodUID != string(pod.UID) || enrolled.PodName != pod.Name ||
			enrolled.ShapeDigest != lineage.Birth.TemplateDigest || enrolled.CreatorUID != lineage.CreatorUID ||
			enrolled.CreatorName != kubeobserve.NativeJobPodCreator {
			return TerminalJobPrepareConfirmation{}, jobledger.ErrUnavailable
		}
		// Native Prepare records the validating AdmissionReview UID in the
		// receipt. The Metadata audit ID belongs to the external audit path.
		authorizationID = enrolled.AdmissionUID
	}
	if !jwsv1.ValidJTI(authorizationID) {
		return TerminalJobPrepareConfirmation{}, jobledger.ErrUnavailable
	}
	receipt, err := v.receipts.ConfirmReceipt(ctx, jobissuance.ReceiptLookup{
		Scope: scope, Marker: marker, Pod: expectedPod,
		Job: workloadgrant.JobProvenance{
			OwnerID: ticket.Scope.OwnerID, TargetID: ticket.Scope.TargetID, ControllerID: ticket.ControllerID,
			RunKey: ticket.Key.RunKey, DefinitionDigest: ticket.DefinitionDigest, ChangeDigest: ticket.ChangeDigest,
			Name: ticket.Slot.Name, UID: string(lineage.Job.UID),
		},
		AuditID: authorizationID, ACLDigest: profile.ACLDigest,
		ProtectedTargetsDigest: ticket.Pair.TargetsDigest, Bindings: bindings,
	})
	if err != nil || ctx.Err() != nil || receipt.Digest != marker.ReceiptDigest ||
		receipt.RecordedAt.IsZero() {
		return TerminalJobPrepareConfirmation{}, jobledger.ErrUnavailable
	}
	confirmed := TerminalJobPrepareConfirmation{Runtime: native, Receipt: receipt}
	if v.stopHistory != nil {
		stop, err := v.stoppedSandbox(ctx, lineage.Job.UID, native)
		if err != nil {
			return TerminalJobPrepareConfirmation{}, err
		}
		confirmed.Stop = &stop
	}
	return confirmed, nil
}

func (v *TerminalJobPrepareVerifier) stoppedSandbox(ctx context.Context, jobUID kubeobserve.UID,
	native kubeobserve.TerminalJobRuntimeObservation,
) (kubeobserve.JobPodCgroupStopSample, error) {
	key := kubeobserve.JobPodCgroupKey{Scope: native.Key.Scope, NamespaceUID: native.Key.NamespaceUID,
		JobUID: jobUID, PodUID: native.Key.PodUID, SandboxID: native.Key.SandboxID}
	stop, err := v.stopHistory(ctx, key)
	if err != nil || ctx.Err() != nil || stop.Key != key ||
		native.SandboxCreatedAt.Unix() <= 0 || !stop.SandboxCreatedAt.Equal(native.SandboxCreatedAt) ||
		stop.SandboxAttempt != native.SandboxAttempt || native.StartedAt.IsZero() || native.FinishedAt.IsZero() ||
		stop.SampledAt.Before(native.StartedAt) || stop.SampledAt.Before(native.FinishedAt) {
		return kubeobserve.JobPodCgroupStopSample{}, jobledger.ErrUnavailable
	}
	return stop, nil
}

func matchesTerminalJobContainer(lineage *TerminalJobLineage, native kubeobserve.TerminalJobRuntimeObservation) bool {
	ticket, pod, profile := lineage.Ticket, lineage.Birth.Pod, lineage.Profile
	key := native.Key
	expectedScope := statusevidence.Scope{Address: ticket.Scope.Address, AssignmentGeneration: ticket.Pair.Generation,
		SpecRevision: ticket.Pair.Revision, ProtectedTargetsDigest: ticket.Pair.TargetsDigest}
	if !validTicket(ticket) || profile.Scope != expectedScope || profile.ComponentID != ticket.Key.ComponentID ||
		profile.ClusterID != ticket.Slot.ClusterID || profile.NamespaceUID != ticket.Slot.NamespaceUID ||
		profile.DirectDelivery.FederationTokenAudience == "" || lineage.Job.UID == "" ||
		lineage.Job.UID != lineage.Birth.Controller.UID || lineage.Job.Name != ticket.Slot.Name ||
		lineage.Job.Namespace != ticket.Slot.Namespace || lineage.Job.NamespaceUID != key.NamespaceUID ||
		lineage.Birth.NamespaceUID != key.NamespaceUID || lineage.Birth.ServiceAccountUID != kubeobserve.UID(profile.ServiceAccountUID) ||
		pod.Namespace != ticket.Slot.Namespace || pod.ServiceAccountName != ticket.Scope.Address.ApplicationID ||
		(pod.Phase != kubeobserve.PodSucceeded && pod.Phase != kubeobserve.PodFailed) ||
		native.PodResourceVersion == "" || native.PodResourceVersion != pod.ResourceVersion ||
		(native.ExitCode == 0) != (pod.Phase == kubeobserve.PodSucceeded) ||
		lineage.Launch.ChangeDigest != ticket.ChangeDigest || lineage.Launch.Plan.ImageDigest != ticket.ImageDigest ||
		key.Scope.InstallationID != ticket.Scope.InstallationID || key.Scope.ClusterID != ticket.Slot.ClusterID ||
		key.NamespaceUID != kubeobserve.UID(ticket.Slot.NamespaceUID) || key.PodUID != pod.UID || key.ContainerName != "app" ||
		key.Attempt != 0 || key.ContainerID == "" || len(pod.ContainerStatuses) != 1 {
		return false
	}
	app := pod.ContainerStatuses[0]
	return app.Name == key.ContainerName && app.State == kubeobserve.ContainerTerminated && app.RestartCount == 0 &&
		app.ContainerID == "containerd://"+key.ContainerID && app.Termination != nil && app.Termination.ContainerID == app.ContainerID &&
		app.Termination.ExitCode != nil && native.ExitCode == *app.Termination.ExitCode
}

func matchesTerminalJobBirth(lineage *TerminalJobLineage, native kubeobserve.TerminalJobRuntimeObservation, birth kubeobserve.ManifestBirth) bool {
	// Containerd writes the metadata CreatedAt before the CRI plugin samples
	// its own CreatedAt. Both precede the Guard's CREATE journal and Start.
	return birth.ImageReference != "" && birth.ImageReference == lineage.Launch.DirectApproval().ApplicationImage &&
		birth.ImageReference == native.RequestedImage && birth.ManifestDigest == lineage.Launch.ManifestDigest &&
		workloaddelivery.ValidMaterialDigest(native.ConfigDigest) && native.ConfigDigest != birth.ManifestDigest &&
		birth.ConfigDigest == native.ConfigDigest && birth.ContainerCreatedAt.Unix() > 0 &&
		!native.ContainerCreatedAt.Before(birth.ContainerCreatedAt) &&
		!birth.RecordedAt.Before(native.ContainerCreatedAt) && !birth.RecordedAt.After(native.StartedAt)
}

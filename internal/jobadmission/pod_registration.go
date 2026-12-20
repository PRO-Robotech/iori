// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobadmission

import (
	"context"
	"encoding/json"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

type PodRegistrationConfig struct {
	Scope                   jobledger.Scope
	ClusterID, NamespaceUID string
	ControllerID            string
	ActivationID            string
	AdmissionProfileDigest  string
}

type PodRegistrationLedger interface {
	ReadSlot(context.Context, jobledger.Slot) (*jobledger.Entry, error)
	ReadOpenActivation(context.Context, jobledger.Gate) (string, error)
	RegisterPodAttempt(context.Context, jobledger.PodAdmissionJob, jobledger.PodAttemptCandidate) error
}

type BoundRunTemplateReader interface {
	ReadRunTemplate(context.Context, jobledger.Ticket, string) (json.RawMessage, error)
}

type podRegistrationOwner struct {
	cfg    PodRegistrationConfig
	ledger PodRegistrationLedger
	native BoundRunTemplateReader
	plans  RunTemplateVerifier
}

// NewPodRegistrationOwner checks a launcher observation against independently
// obtained Job, approval and namespace identities before writing the journal.
func NewPodRegistrationOwner(cfg PodRegistrationConfig, ledger PodRegistrationLedger, native BoundRunTemplateReader,
	plans RunTemplateVerifier) (launchadmission.JobPodRegistrar, error) {
	if ledger == nil || native == nil || plans == nil || !jwsv1.ValidJTI(cfg.ActivationID) ||
		!workloaddelivery.ValidMaterialDigest(cfg.AdmissionProfileDigest) || !jwsv1.ValidApplicationID(cfg.Scope.Address.ApplicationID) {
		return nil, jobledger.ErrInvalid
	}
	for _, id := range []string{cfg.Scope.InstallationID, cfg.Scope.OwnerID, cfg.Scope.TargetID, cfg.Scope.Address.AccountID,
		cfg.Scope.Address.ProjectID, cfg.Scope.Address.EnvironmentID, cfg.ClusterID, cfg.NamespaceUID, cfg.ControllerID} {
		if !jwsv1.ValidID(id) {
			return nil, jobledger.ErrInvalid
		}
	}
	return &podRegistrationOwner{cfg: cfg, ledger: ledger, native: native, plans: plans}, nil
}

func (o *podRegistrationOwner) RegisterJobPod(ctx context.Context, pod launchadmission.JobPodRegistration) error {
	if !pod.Valid() {
		return jobledger.ErrInvalid
	}
	if pod.Namespace != o.cfg.Scope.Address.AccountID || pod.ServiceAccount != o.cfg.Scope.Address.ApplicationID {
		return jobledger.ErrDenied
	}
	slot := jobledger.Slot{ClusterID: o.cfg.ClusterID, NamespaceUID: o.cfg.NamespaceUID, Namespace: pod.Namespace, Name: pod.JobName}
	entry, err := o.ledger.ReadSlot(ctx, slot)
	if err != nil {
		return err
	}
	if entry == nil || entry.Ticket.Slot != slot || entry.Ticket.Scope != o.cfg.Scope || entry.Ticket.ControllerID != o.cfg.ControllerID ||
		entry.Ticket.Key.InstallationID != o.cfg.Scope.InstallationID || entry.Ticket.Key.Address != o.cfg.Scope.Address ||
		jobledger.JobName(entry.Ticket.Key) != pod.JobName || entry.FenceClaimed || entry.State != jobledger.Created ||
		entry.Object != (jobledger.Physical{UID: pod.JobUID, Kind: jobledger.PhysicalRun}) ||
		pod.AssignmentGeneration != strconv.FormatInt(entry.Ticket.Pair.Generation, 10) ||
		pod.Revision != strconv.FormatInt(entry.Ticket.Pair.Revision, 10) ||
		(!entry.HasBaseAdmission() && !entry.HasTrustedAdmission()) || !entry.Admission.Fresh(time.Now()) {
		return jobledger.ErrDenied
	}
	template, err := o.native.ReadRunTemplate(ctx, entry.Ticket, entry.Object.UID)
	if err != nil {
		return err
	}
	proof, ok := ReadProtectedTemplate(template, o.cfg.Scope.Address.ApplicationID)
	if !ok || proof.ProfileID != pod.ProfileID || proof.ProfileDigest != pod.ProfileDigest || proof.LaunchPlanDigest != pod.LaunchPlanDigest ||
		proof.Generation != pod.AssignmentGeneration || proof.Revision != pod.Revision ||
		(entry.Admission.Trusted() && proof.Image.Digest != entry.Admission.ManifestDigest) {
		return jobledger.ErrDenied
	}
	// For a base run the declaration can name an OCI index. The protected
	// plan binds the selected platform manifest to this exact template.
	if entry.Admission.Trusted() || entry.Admission.ActivationBundleDigest != "" {
		err = verifyPolicyTemplate(ctx, o.plans, *entry, template)
	} else {
		err = o.plans.VerifyRunTemplate(ctx, entry.Ticket, template)
	}
	if err != nil {
		return err
	}
	activation, err := o.ledger.ReadOpenActivation(ctx, entry.Admission.Gate)
	if err != nil {
		return err
	}
	if activation != entry.Admission.ActivationBundleDigest || !entry.Admission.Fresh(time.Now()) {
		return jobledger.ErrDenied
	}
	return o.ledger.RegisterPodAttempt(ctx, jobledger.PodAdmissionJob{Ticket: entry.Ticket, JobUID: entry.Object.UID,
		ActivationID: o.cfg.ActivationID, ProfileDigest: o.cfg.AdmissionProfileDigest}, jobledger.PodAttemptCandidate{
		PodName: pod.PodName, PodUID: pod.PodUID, AdmissionUID: pod.AdmissionUID, ShapeDigest: pod.ShapeDigest,
		CreatorName: pod.Creator, CreatorUID: pod.CreatorUID,
	})
}

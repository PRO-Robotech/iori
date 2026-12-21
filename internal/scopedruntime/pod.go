// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package scopedruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// PodClaimClient reserves the Guard's installed Pod step. The implementation
// is enrolled for this role and must claim the exact opening and predecessors.
type PodClaimClient interface {
	Claim(context.Context, string, uint16, string, []workloadobservation.ObservationOutcome) (string, error)
}

// PodEvidenceReader returns only the controller-confirmed provenance needed
// to sign this step. The Guard never holds a Kubernetes or audit credential.
type PodEvidenceReader func(context.Context, workloadfederation.ApprovalQuery, *deploymentrender.ApprovedLaunch) (*PodEvidence, error)

type PodObserverConfig struct {
	Key                workloadfence.Key
	Step               uint16
	OwnerURI           string
	FederationAudience string
	Renderer           *deploymentrender.Renderer
	Pods               PodEvidenceReader
	Proofs             *workloadgrant.Verifier
	Openings           *workloadobservation.ObservationOpeningVerifier
	Claims             PodClaimClient
	Signer             *workloadobservation.OwnerReceiptSigner
}

type PodObserver struct {
	config PodObserverConfig
	owner  workloadobservation.ReceiptOwner
}

// ReplicaSetEvidence preserves the receipt's canonical field names. The
// Kubernetes owner decoder expects the distinct API-server wire format.
type ReplicaSetEvidence kubeobserve.OwnerReference

// PodEvidence is the authenticated birth and persisted owner chain. It omits
// raw Pod bodies, audit records, runtime statuses and all credentials.
type PodEvidence struct {
	PodName, Namespace, ServiceAccountName  string
	PodUID, NamespaceUID, ServiceAccountUID kubeobserve.UID
	PodResourceVersion                      kubeobserve.ResourceVersion
	ReplicaSet                              ReplicaSetEvidence
	Deployment                              kubeobserve.DeploymentProvenance
	AuditID, TemplateDigest                 string
	AuditCompletedAt                        time.Time
}

type PodReadback struct {
	Evidence PodEvidence
	Outcome  workloadobservation.ObservationOutcome
}

func NewPodObserver(config PodObserverConfig) (*PodObserver, error) {
	address := config.Key.Address
	if !jwsv1.ValidID(config.Key.InstallationID) || !jwsv1.ValidID(config.Key.OwnerID) || !jwsv1.ValidID(config.Key.TargetID) ||
		!jwsv1.ValidID(address.AccountID) || !jwsv1.ValidID(address.ProjectID) ||
		!jwsv1.ValidApplicationID(address.ApplicationID) || !jwsv1.ValidEnvironmentID(address.EnvironmentID) ||
		config.Step == 0 || config.Step > walauthority.MaxObservationSteps || !ownerhttp.ValidPeerURI(config.OwnerURI) ||
		!workloaddelivery.ValidSubjectTokenAudience(config.FederationAudience) ||
		config.Renderer == nil || config.Pods == nil || config.Proofs == nil || config.Openings == nil ||
		config.Claims == nil || config.Signer == nil {
		return nil, workloadfederation.ErrApprovalUnavailable
	}
	owner, ok := config.Openings.PodClaimOwner(config.Step)
	if !ok || owner.Identity != config.OwnerURI || !config.Openings.MatchesReceiptSigner(config.Step, config.Signer) {
		return nil, workloadfederation.ErrApprovalUnavailable
	}
	return &PodObserver{config: config, owner: owner}, nil
}

// Read runs inside the Guard after it verified the original workload token.
// The signed proof and complete opening batch independently bind the local
// step, including the exact compact opening sent to the claim service.
// The renderer uses the target authenticated by the signed window, including
// its managed-route state, and the checked Plan. Rendering and the controller's Pod
// observation follow the claim.
// An authenticated absence produces ErrApprovalDenied and no positive outcome.
func (o *PodObserver) Read(ctx context.Context, signed workloadobservation.GuardOpenings, proof string,
	predecessors []workloadobservation.ObservationOutcome, plan *effectreadback.WorkloadPlan,
) (*PodReadback, error) {
	if o == nil || ctx == nil || ctx.Err() != nil {
		return nil, workloadfederation.ErrApprovalUnavailable
	}
	now := time.Now()
	metadata, err := o.config.Proofs.VerifySignedMetadata(now, proof)
	if err != nil {
		return nil, workloadfederation.ErrApprovalUnavailable
	}
	signed.Openings = slices.Clone(signed.Openings)
	batch, err := o.config.Openings.VerifyGuardOpenings(now, signed, metadata)
	if err != nil {
		return nil, workloadfederation.ErrApprovalUnavailable
	}
	opening, ok := batch.Step(o.config.Step)
	if !ok || opening.Owner() != o.owner {
		return nil, workloadfederation.ErrApprovalUnavailable
	}
	approval := metadata.Approval()
	target := batch.RenderTarget()
	if !o.matchesRenderInput(opening.Target(), approval, target, plan) {
		return nil, workloadfederation.ErrApprovalUnavailable
	}
	// Retain the checked readbacks across the potentially remote Claim call.
	saved, direct := *plan, *plan.DirectDelivery
	saved.Bindings, saved.Render = slices.Clone(plan.Bindings), slices.Clone(plan.Render)
	saved.DirectDelivery = &direct
	read := workloadobservation.GuardReadScope{
		Approval: approval, Endpoint: metadata.Endpoint(), Reference: metadata.Reference(), Keys: metadata.Keys(),
	}
	selector, err := workloadobservation.GuardSelectorDigest(o.config.Step, o.owner, opening.Target(), read)
	if err != nil || selector != opening.SelectorDigest() {
		return nil, workloadfederation.ErrApprovalUnavailable
	}
	ctx, cancel := context.WithDeadline(ctx, opening.Deadline())
	defer cancel()
	if ctx.Err() != nil || !time.Now().Before(opening.Deadline()) {
		return nil, workloadfederation.ErrApprovalUnavailable
	}
	reservation, err := o.config.Claims.Claim(ctx, signed.Openings[o.config.Step-1], o.config.Step, selector, predecessors)
	if err != nil || ctx.Err() != nil {
		return nil, workloadfederation.ErrApprovalUnavailable
	}
	reserved, err := o.config.Openings.VerifyReservation(time.Now(), reservation, opening)
	if err != nil || ctx.Err() != nil || opening.VerifyClaim(time.Now(), predecessors, reserved.Claim) != nil {
		return nil, workloadfederation.ErrApprovalUnavailable
	}
	approved, err := o.config.Renderer.RenderApprovedLaunch(ctx, o.config.Key, target, &saved)
	if ctx.Err() != nil {
		return nil, workloadfederation.ErrApprovalUnavailable
	}
	if errors.Is(err, workloadfence.ErrDenied) {
		return nil, workloadfederation.ErrApprovalDenied
	}
	if err != nil {
		return nil, workloadfederation.ErrApprovalUnavailable
	}
	observed, err := o.config.Pods(ctx, approval.Query, approved)
	if err != nil || ctx.Err() != nil {
		return nil, workloadfederation.ErrApprovalUnavailable
	}
	if observed == nil {
		return nil, workloadfederation.ErrApprovalDenied
	}
	evidence := *observed
	if !evidence.matches(approval) {
		return nil, workloadfederation.ErrApprovalDenied
	}
	digest, err := evidence.digest()
	if err != nil {
		return nil, workloadfederation.ErrApprovalUnavailable
	}
	measured := time.Now().UTC()
	receipt, err := o.config.Signer.Sign(measured, workloadobservation.OwnerReceipt{
		Slot: reserved.Slot, ResultDigest: digest, MeasuredAt: measured,
	})
	if err != nil {
		return nil, workloadfederation.ErrApprovalUnavailable
	}
	outcome := workloadobservation.ObservationOutcome{
		Claim: reserved.Claim, ResultDigest: digest, MeasuredAt: measured, Receipt: receipt,
	}
	if opening.VerifyOutcome(time.Now(), outcome) != nil || ctx.Err() != nil {
		return nil, workloadfederation.ErrApprovalUnavailable
	}
	return &PodReadback{Evidence: evidence, Outcome: outcome}, nil
}

func (o *PodObserver) matchesRenderInput(pin workloadobservation.ObservationTarget, approval workloadgrant.Approval,
	target *ioriv1.ControllerTarget, plan *effectreadback.WorkloadPlan,
) bool {
	key := o.config.Key
	if key.InstallationID != approval.Scope.InstallationID || key.Address != pin.Scope.Address || key.TargetID != pin.WorkloadTargetID ||
		plan == nil || plan.Scope != pin.Scope || plan.Target != (store.FenceTarget{Kind: "workloads", TargetID: key.TargetID}) ||
		plan.ComponentID != pin.ComponentID || plan.ClusterID != pin.ClusterID || plan.ProfileID != pin.ProfileID ||
		plan.ProfileDigest != pin.ProfileDigest || plan.LaunchPlanDigest != approval.Query.LaunchPlanDigest || plan.ACLDigest != approval.ACLDigest ||
		plan.NamespaceUID != approval.Scope.NamespaceUID || plan.ServiceAccountUID != approval.Scope.ServiceAccountUID ||
		plan.VaultAudience != approval.VaultAudience || plan.DirectDelivery == nil ||
		plan.DirectDelivery.MaterialDigest != approval.Query.MaterialDigest ||
		plan.DirectDelivery.SubjectTokenAudience != approval.ProfileTokenAudience ||
		plan.DirectDelivery.FederationTokenAudience != o.config.FederationAudience {
		return false
	}
	snapshot := target.GetCurrent()
	if snapshot.GetSpec() == nil || snapshot.GetRevision() != pin.Scope.SpecRevision || snapshot.GetNormalizationVersion() != pin.NormalizationVersion ||
		snapshot.GetSpecDigest() != pin.SpecDigest || target.GetProtectedTargetsDigest() != pin.Scope.ProtectedTargetsDigest {
		return false
	}
	return workloaddelivery.ValidMaterialDigest(pin.RenderTargetDigest) && workloaddelivery.ValidMaterialDigest(pin.TrustedBuildDigest)
}

// EvidenceFromBirth drops raw Kubernetes and audit records at the controller boundary.
func EvidenceFromBirth(birth kubeobserve.AdmittedPodProvenance) PodEvidence {
	return PodEvidence{PodName: birth.Pod.Name, Namespace: birth.Pod.Namespace, ServiceAccountName: birth.Pod.ServiceAccountName,
		PodUID: birth.Pod.UID, NamespaceUID: birth.NamespaceUID, ServiceAccountUID: birth.ServiceAccountUID,
		PodResourceVersion: birth.Pod.ResourceVersion, ReplicaSet: ReplicaSetEvidence(birth.Controller), Deployment: birth.Deployment,
		AuditID: birth.AuditID, TemplateDigest: birth.TemplateDigest, AuditCompletedAt: birth.CompletedAt.UTC()}
}

func (e PodEvidence) matches(approval workloadgrant.Approval) bool {
	return e.PodName == approval.Query.PodName && string(e.PodUID) == approval.Query.PodUID &&
		e.Namespace == approval.Scope.AccountID && e.ServiceAccountName == approval.Scope.ApplicationID &&
		string(e.NamespaceUID) == approval.Scope.NamespaceUID && string(e.ServiceAccountUID) == approval.Scope.ServiceAccountUID &&
		string(e.ReplicaSet.UID) == approval.PodOwnerUID && string(e.Deployment.UID) == approval.RootControllerUID && e.AuditID == approval.AuditID
}

func (e PodEvidence) digest() (string, error) {
	encoded, err := json.Marshal(e)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(append([]byte("iori-scoped-guard-pod-result/v1\x00"), encoded...))
	return "sha256:" + hex.EncodeToString(digest[:]), nil
}

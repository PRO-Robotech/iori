// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobplatform

import (
	"context"
	"maps"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/workloadplans"
)

type terminalJobJournal interface {
	Read(context.Context, jobledger.Key) (*jobledger.Entry, error)
}

type terminalJobPlanStore interface {
	FindApprovedJobPlan(context.Context, workloadplans.JobPlanSelection) (*workloadplans.ApprovedJobPlan, error)
}

type terminalJobAudit interface {
	ReadPodCreateAudit(context.Context, kubeobserve.UID) ([]byte, error)
}

// TerminalJobLineageConfig pins the owner-local sources for one Job component.
// Runs and Plans are WAL-confirmed reads. Audit reads authenticated Metadata
// CREATE events from the same pinned API as Kubernetes.
type TerminalJobLineageConfig struct {
	Scope                  jobledger.Scope
	ComponentID, ClusterID string
	Kubernetes             kubeobserve.PodProvenanceConfig
	Runtime                deploymentrender.JobPodRuntime
	AuditWebhook           string
	Runs                   terminalJobJournal
	Plans                  terminalJobPlanStore
	ReadRetainedPlan       func(context.Context, jobledger.Ticket) (*workloadplans.ApprovedJobPlan, error)
	Audit                  terminalJobAudit
	FenceAudit             *TerminalJobFenceAuditConfig
}

type TerminalJobLineageReader struct {
	scope                  jobledger.Scope
	componentID, clusterID string
	namespaceUID           kubeobserve.UID
	webhook                string
	creator, creatorUID    string
	runs                   terminalJobJournal
	nativeAdmission        bool
	readPlan               func(context.Context, jobledger.Ticket) (*workloadplans.ApprovedJobPlan, error)
	audit                  terminalJobAudit
	fenceAudit             *terminalJobFenceAudit
	jobs                   *kubeobserve.JobReader
	pods                   *kubeobserve.PodProvenanceReader
	verifier               *deploymentrender.SealedJobPodVerifier
}

// TerminalJobPodIdentity selects one exact Pod version from native inventory.
type TerminalJobPodIdentity struct {
	Name            string
	UID             kubeobserve.UID
	ResourceVersion kubeobserve.ResourceVersion
}

// TerminalJobLineage pairs the sealed approval with exact observations of the
// native Job and birth of one terminal Pod. Runtime execution, applied
// bindings, and complete inventory and drain require independent evidence.
type TerminalJobLineage struct {
	Ticket          jobledger.Ticket
	Job             kubeobserve.JobObservation
	Birth           kubeobserve.AdmittedPodProvenance
	CreatorUID      string
	NativeAdmission *jobledger.PodAttemptCandidate
	Profile         *effectreadback.WorkloadPlan
	Launch          *deploymentrender.ApprovedJobLaunch
}

func NewTerminalJobLineageReader(cfg TerminalJobLineageConfig) (*TerminalJobLineageReader, error) {
	return newTerminalJobLineageReader(cfg, false)
}

// NewNativeTerminalJobLineageReader uses the closed WAL Pod registration set
// of the installed controller. Fence CREATE still needs its own Metadata audit.
func NewNativeTerminalJobLineageReader(cfg TerminalJobLineageConfig) (*TerminalJobLineageReader, error) {
	if cfg.Scope.InstallationID != "iori-mvp" || cfg.Scope.OwnerID != "native-jobs" || cfg.Scope.TargetID != "native-jobs" ||
		cfg.ClusterID != "iori-kind" || cfg.Runtime.PodCreator != kubeobserve.NativeJobPodCreator ||
		!jwsv1.ValidJTI(cfg.Runtime.PodCreatorUID) || cfg.Audit != nil || cfg.AuditWebhook != "" ||
		cfg.ReadRetainedPlan == nil || cfg.Plans != nil {
		return nil, jobledger.ErrInvalid
	}
	return newTerminalJobLineageReader(cfg, true)
}

func newTerminalJobLineageReader(cfg TerminalJobLineageConfig, native bool) (*TerminalJobLineageReader, error) {
	scope, kube, runtime := cfg.Scope, cfg.Kubernetes, cfg.Runtime
	address := scope.Address
	if !validAddress(address) || !jwsv1.ValidApplicationID(address.ApplicationID) || !jwsv1.ValidEnvironmentID(address.EnvironmentID) ||
		!jwsv1.ValidID(scope.InstallationID) || !jwsv1.ValidID(scope.OwnerID) || !jwsv1.ValidID(scope.TargetID) ||
		!dnsLabel.MatchString(cfg.ComponentID) || !jwsv1.ValidID(cfg.ClusterID) || !jwsv1.ValidID(string(kube.NamespaceUID)) ||
		kube.Namespace != address.AccountID || kube.Deployment != nil || !maps.Equal(kube.MatchLabels, runtime.Labels) ||
		!jwsv1.ValidID(runtime.PodCreatorUID) || cfg.Runs == nil || (!native && (cfg.Audit == nil || cfg.Plans == nil || cfg.ReadRetainedPlan != nil)) {
		return nil, jobledger.ErrInvalid
	}
	if !native {
		if _, err := kubeobserve.NewMetadataPodCreateSelector(cfg.AuditWebhook, address.AccountID, runtime.PodCreator); err != nil {
			return nil, jobledger.ErrInvalid
		}
	}
	verifier, err := deploymentrender.NewSealedJobPodVerifier(runtime)
	if err != nil {
		return nil, jobledger.ErrInvalid
	}
	pods, err := kubeobserve.NewPodProvenanceReader(kube)
	if err != nil {
		return nil, jobledger.ErrInvalid
	}
	jobs, err := kubeobserve.NewJobReader(kubeobserve.JobConfig{
		Config: kube.Config, NamespaceUID: kube.NamespaceUID, CommandMarkerAnnotation: kubeobserve.JobCommandAnnotation,
	})
	if err != nil {
		return nil, jobledger.ErrInvalid
	}
	var fenceAudit *terminalJobFenceAudit
	if cfg.FenceAudit != nil {
		fenceAudit, err = newTerminalJobFenceAudit(kube, *cfg.FenceAudit)
		if err != nil {
			return nil, err
		}
	}
	readPlan := cfg.ReadRetainedPlan
	if !native {
		readPlan = func(ctx context.Context, ticket jobledger.Ticket) (*workloadplans.ApprovedJobPlan, error) {
			return cfg.Plans.FindApprovedJobPlan(ctx, retainedPlanSelection(ticket))
		}
	}
	return &TerminalJobLineageReader{
		scope: scope, componentID: cfg.ComponentID, clusterID: cfg.ClusterID, namespaceUID: kube.NamespaceUID,
		webhook: cfg.AuditWebhook, creator: runtime.PodCreator, creatorUID: runtime.PodCreatorUID,
		runs: cfg.Runs, nativeAdmission: native, readPlan: readPlan, audit: cfg.Audit, fenceAudit: fenceAudit, jobs: jobs, pods: pods, verifier: verifier,
	}, nil
}

// Observe verifies terminal Pod lineage after the settlement caller has been
// authorized. The private approval is selected only after WAL-confirmed
// enrollment and uses the ticket's original controller and pair. A missing
// Job, Pod, audit event or approval leaves the lineage unavailable.
func (r *TerminalJobLineageReader) Observe(ctx context.Context, ticket jobledger.Ticket, physical jobledger.Physical,
	observation kubeobserve.JobObservation, pod TerminalJobPodIdentity,
) (*TerminalJobLineage, error) {
	if r == nil || r.nativeAdmission || r.jobs == nil || ctx == nil || ctx.Err() != nil {
		return nil, jobledger.ErrUnavailable
	}
	if pod.Name == "" || !jwsv1.ValidJTI(string(pod.UID)) || string(pod.UID) == physical.UID ||
		pod.ResourceVersion == "0" || !nativeToken.MatchString(string(pod.ResourceVersion)) {
		return nil, jobledger.ErrDenied
	}
	_, job, err := r.openTerminalJob(ctx, ticket, physical, observation)
	if err != nil {
		return nil, err
	}
	lineage, err := r.verifyTerminalPod(ctx, ticket, job, pod, nil)
	if err != nil {
		return nil, err
	}
	latest, err := r.jobs.Get(ctx, terminalJobQuery(ticket, physical))
	if err != nil || !sameTerminalJob(latest, job) {
		return nil, jobledger.ErrUnavailable
	}
	_, enrolled := r.readEnrolled(ctx, ticket, physical)
	if !enrolled {
		return nil, jobledger.ErrUnavailable
	}
	lineage.Job = latest
	return lineage, nil
}

func (r *TerminalJobLineageReader) openTerminalJob(ctx context.Context, ticket jobledger.Ticket, physical jobledger.Physical,
	observation kubeobserve.JobObservation,
) (jobledger.Entry, kubeobserve.JobObservation, error) {
	if r == nil || r.jobs == nil || ctx == nil || ctx.Err() != nil {
		return jobledger.Entry{}, kubeobserve.JobObservation{}, jobledger.ErrUnavailable
	}
	if !validTicket(ticket) || ticket.Scope != r.scope || ticket.Key.ComponentID != r.componentID ||
		ticket.Slot.ClusterID != r.clusterID || ticket.Slot.NamespaceUID != string(r.namespaceUID) ||
		physical.Kind != jobledger.PhysicalRun || !jwsv1.ValidJTI(physical.UID) {
		return jobledger.Entry{}, kubeobserve.JobObservation{}, jobledger.ErrDenied
	}
	if observation.Name != ticket.Slot.Name || observation.Namespace != ticket.Slot.Namespace ||
		observation.NamespaceUID != r.namespaceUID || string(observation.UID) != physical.UID {
		return jobledger.Entry{}, kubeobserve.JobObservation{}, jobledger.ErrUnavailable
	}
	if _, _, err := jobledger.NativeOutcome(observation); err != nil {
		return jobledger.Entry{}, kubeobserve.JobObservation{}, jobledger.ErrUnavailable
	}
	entry, ok := r.readEnrolled(ctx, ticket, physical)
	if !ok {
		return jobledger.Entry{}, kubeobserve.JobObservation{}, jobledger.ErrUnavailable
	}
	job, err := r.jobs.Get(ctx, terminalJobQuery(ticket, physical))
	if err != nil || !sameTerminalJob(job, observation) {
		return jobledger.Entry{}, kubeobserve.JobObservation{}, jobledger.ErrUnavailable
	}
	return entry, job, nil
}

func (r *TerminalJobLineageReader) verifyTerminalPod(ctx context.Context, ticket jobledger.Ticket,
	job kubeobserve.JobObservation, pod TerminalJobPodIdentity, registered *jobledger.PodAttemptCandidate,
) (*TerminalJobLineage, error) {
	selection := retainedPlanSelection(ticket)
	record, err := r.readPlan(ctx, ticket)
	if err != nil || record == nil || record.Selection != selection || record.Plan.Slot != ticket.Slot ||
		record.DefinitionDigest != ticket.DefinitionDigest || record.ChangeDigest != ticket.ChangeDigest ||
		record.Plan.ImageDigest != ticket.ImageDigest {
		return nil, jobledger.ErrUnavailable
	}
	profile, _, err := record.DecodeDeliveryProfile()
	if err != nil {
		return nil, jobledger.ErrUnavailable
	}
	run := jobledger.ActiveRunQuery{Gate: selection.Gate, Key: ticket.Key, Slot: ticket.Slot, JobUID: string(job.UID),
		DefinitionDigest: ticket.DefinitionDigest, ChangeDigest: ticket.ChangeDigest}
	launch, err := r.verifier.Open(run, profile, record.Plan.PodTemplate, ticket.ImageDigest, record.ManifestDigest)
	if err != nil {
		return nil, jobledger.ErrUnavailable
	}
	if registered != nil {
		if !r.nativeAdmission || registered.PodName != pod.Name || registered.PodUID != string(pod.UID) ||
			registered.CreatorName != r.creator || registered.CreatorUID != r.creatorUID || !jwsv1.ValidJTI(registered.AdmissionUID) {
			return nil, jobledger.ErrUnavailable
		}
		birth, err := r.pods.VerifyRegisteredTerminalJobLaunch(ctx, kubeobserve.PodProvenanceQuery{
			Name: pod.Name, UID: pod.UID, ResourceVersion: pod.ResourceVersion, ServiceAccountName: ticket.Scope.Address.ApplicationID,
			ServiceAccountUID: kubeobserve.UID(profile.ServiceAccountUID), FinalCreateDigest: registered.ShapeDigest,
			Owner: kubeobserve.OwnerReference{APIVersion: "batch/v1", Kind: "Job", Name: job.Name, UID: job.UID, Controller: true},
		}, launch.VerifyPod)
		if err != nil {
			return nil, jobledger.ErrUnavailable
		}
		return &TerminalJobLineage{Ticket: ticket, Job: job, Birth: kubeobserve.AdmittedPodProvenance{PodProvenance: birth},
			CreatorUID: r.creatorUID, NativeAdmission: registered, Profile: profile, Launch: launch}, nil
	}
	if r.audit == nil {
		return nil, jobledger.ErrUnavailable
	}
	event, err := r.audit.ReadPodCreateAudit(ctx, pod.UID)
	defer clear(event)
	if err != nil || len(event) == 0 || ctx.Err() != nil {
		return nil, jobledger.ErrUnavailable
	}
	birth, err := r.pods.VerifyAdmittedTerminalJobLaunch(ctx, kubeobserve.TerminalJobPodProvenanceQuery{
		JobPodProvenanceQuery: kubeobserve.JobPodProvenanceQuery{
			Name: pod.Name, UID: pod.UID, ResourceVersion: pod.ResourceVersion, JobName: ticket.Slot.Name,
			ServiceAccountName: ticket.Scope.Address.ApplicationID, ServiceAccountUID: kubeobserve.UID(profile.ServiceAccountUID),
			WebhookName: r.webhook, Creator: r.creator, CreatorUID: r.creatorUID,
		},
		JobUID: job.UID,
	}, event, launch.VerifyPod)
	if err != nil {
		return nil, jobledger.ErrUnavailable
	}
	return &TerminalJobLineage{Ticket: ticket, Job: job, Birth: birth, CreatorUID: r.creatorUID, Profile: profile, Launch: launch}, nil
}

func (r *TerminalJobLineageReader) readEnrolled(ctx context.Context, ticket jobledger.Ticket, physical jobledger.Physical) (jobledger.Entry, bool) {
	entry, err := r.runs.Read(ctx, ticket.Key)
	if err != nil || ctx.Err() != nil || entry == nil || entry.State != jobledger.Created ||
		entry.Ticket != ticket || entry.Object != physical {
		return jobledger.Entry{}, false
	}
	return *entry, true
}

func terminalJobQuery(ticket jobledger.Ticket, physical jobledger.Physical) kubeobserve.JobQuery {
	return kubeobserve.JobQuery{Name: ticket.Slot.Name, UID: kubeobserve.UID(physical.UID), CommandMarker: ticket.RunMarker}
}

func sameTerminalJob(job, expected kubeobserve.JobObservation) bool {
	state, completedAt, err := jobledger.NativeOutcome(job)
	wantState, wantCompletedAt, wantErr := jobledger.NativeOutcome(expected)
	return err == nil && wantErr == nil && job.ResourceVersion == expected.ResourceVersion &&
		state == wantState && completedAt.Equal(wantCompletedAt)
}

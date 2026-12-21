// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"time"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/observationregistry"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

// Job logs use the controller's existing native readback and ledger. Neither
// the Job nor Vector receives credentials to look up orders or decide tenancy.
func (r installedNativeJobRuntime) jobLogReconciler(authority *controllertarget.JobAuthority,
	scope jobledger.Scope, component string, identity kubeobserve.ProfileIdentityQuery, jobs *kubeobserve.JobReader,
	confirmPlan func(context.Context, jobledger.Ticket) error,
) func(context.Context, workloadfence.Pair, func(context.Context) error) error {
	w := r.config
	if w.config.NativeAdmission == nil || w.config.NativeAdmission.ManagedHTTPS == nil ||
		w.config.NativeAdmission.ManagedHTTPS.ObservationRegistry == nil {
		return nil
	}
	return func(ctx context.Context, pair workloadfence.Pair, confirm func(context.Context) error) error {
		runtime := w.managedHTTPS()
		if runtime == nil || runtime.registry == nil || confirm == nil {
			return jobledger.ErrUnavailable
		}
		// The installation authority reads the current revision and checks the
		// pinned Namespace and ServiceAccount, even for an already settled run.
		query, err := authority.ReadCurrentJobDefinition(ctx, component)
		if err != nil {
			return err
		}
		gate := jobledger.Gate{Scope: scope, ControllerID: r.controller, Pair: jobledger.Pair(pair), Open: true}
		if query.Gate != gate || query.Key.ComponentID != component {
			return jobledger.ErrStale
		}
		entry, err := r.ledger.Read(ctx, query.Key)
		if err != nil || entry == nil {
			return err
		}
		if !r.currentJobLogRun(query, identity, *entry) {
			return jobledger.ErrStale
		}
		reader, err := w.workloadLogReader(scope.Address)
		if err != nil {
			return err
		}
		defer reader.CloseIdleConnections()
		current, err := reader.List(ctx)
		if err != nil {
			return err
		}
		recheck := func(ctx context.Context) error {
			if err := confirm(ctx); err != nil {
				return err
			}
			activation, err := authority.ReadOpenActivation(ctx, gate)
			if err != nil {
				return err
			}
			// The base policy has no trusted-build transition and uses an empty pin.
			if activation != entry.Admission.ActivationBundleDigest {
				return jobledger.ErrStale
			}
			if err := confirmPlan(ctx, entry.Ticket); err != nil {
				return err
			}
			job, err := jobs.Get(ctx, kubeobserve.JobQuery{Name: entry.Ticket.Slot.Name,
				UID: kubeobserve.UID(entry.Object.UID), CommandMarker: entry.Ticket.RunMarker})
			if err != nil {
				return err
			}
			if job.DeletionTimestamp != nil {
				return jobledger.ErrStale
			}
			return nil
		}
		source := jobLogSource{identity: identity, ticket: entry.Ticket, jobUID: entry.Object.UID, creatorUID: r.creatorUID,
			admission: r.ledger.ReadJobLogAdmission, persisted: reader.ReadJobLogPod}
		return source.publish(ctx, runtime.registry, current.Pods, recheck)
	}
}

func (r installedNativeJobRuntime) currentJobLogRun(query controllertarget.JobPlanQuery, identity kubeobserve.ProfileIdentityQuery, entry jobledger.Entry) bool {
	t := entry.Ticket
	component := installedJobComponent(query)
	if component == nil || !r.ownsJob(t) || !query.Gate.Open || query.Gate.Scope != t.Scope || query.Gate.ControllerID != t.ControllerID ||
		query.Key != t.Key || query.Gate.Pair != t.Pair || query.DefinitionDigest != t.DefinitionDigest ||
		identity.ClusterID != t.Slot.ClusterID || string(identity.NamespaceUID) != t.Slot.NamespaceUID ||
		identity.AccountID != t.Key.Address.AccountID || identity.ApplicationID != t.Key.Address.ApplicationID ||
		entry.State != jobledger.Created || entry.FenceClaimed || entry.Object.Kind != jobledger.PhysicalRun || entry.Object.UID == "" {
		return false
	}
	image, err := spec.ParseImage(component.GetImage())
	return err == nil && image.Digest == t.ImageDigest
}

type jobLogSource struct {
	identity           kubeobserve.ProfileIdentityQuery
	ticket             jobledger.Ticket
	jobUID, creatorUID string
	admission          func(context.Context, jobledger.Ticket, string, string, string) (*jobledger.PodAttemptCandidate, error)
	persisted          func(context.Context, kubeobserve.PodProvenanceQuery) (time.Time, error)
}

func (s jobLogSource) publish(ctx context.Context, registry observationregistry.Store, pods []kubeobserve.Pod, confirm func(context.Context) error) error {
	t := s.ticket
	owner := kubeobserve.OwnerReference{APIVersion: "batch/v1", Kind: "Job", Name: t.Slot.Name, UID: kubeobserve.UID(s.jobUID), Controller: true}
	var bindings []observationregistry.WorkloadBinding
	var attempts []jobledger.PodAttemptCandidate
	for _, pod := range pods {
		if pod.DeletionTimestamp != nil || pod.Namespace != t.Slot.Namespace || pod.ServiceAccountName != s.identity.ApplicationID ||
			len(pod.OwnerReferences) != 1 || pod.OwnerReferences[0] != owner {
			continue
		}
		// A retained terminal Pod must not occupy a live registry slot forever.
		// The last projection outlives Vector's early-log buffer. History is
		// already in VictoriaLogs and remains addressable through the tenant.
		if !jobLogWindowOpen(pod, time.Now()) {
			continue
		}
		a, err := s.admission(ctx, t, s.jobUID, pod.Name, string(pod.UID))
		if err != nil {
			return err
		}
		if a == nil || a.PodName != pod.Name || a.PodUID != string(pod.UID) || a.CreatorName != kubeobserve.NativeJobPodCreator ||
			a.CreatorUID != s.creatorUID || a.ShapeDigest == "" {
			continue
		}
		created, err := s.persisted(ctx, kubeobserve.PodProvenanceQuery{Name: a.PodName, UID: pod.UID,
			ServiceAccountName: s.identity.ApplicationID, ServiceAccountUID: s.identity.ServiceAccountUID, Owner: owner, FinalCreateDigest: a.ShapeDigest})
		if err != nil {
			continue
		}
		attempts = append(attempts, *a)
		bindings = append(bindings, observationregistry.WorkloadBinding{
			InstallationID: t.Scope.InstallationID, ClusterID: t.Slot.ClusterID, Address: kubeobserve.RouteReferenceAddress(t.Scope.Address),
			Pair: workloadfence.Pair(t.Pair), NamespaceUID: t.Slot.NamespaceUID, JobUID: s.jobUID,
			PodName: pod.Name, PodUID: a.PodUID, CreatedAt: created.UnixMilli(), ObservedAt: time.Now().UnixMilli(),
		})
	}
	if len(bindings) == 0 {
		return ctx.Err()
	}
	// Keep the same original admission across registry CAS retries. The
	// assignment, plan, native parent and open gate can change independently.
	return observationregistry.PublishWorkloads(ctx, registry, bindings, func(ctx context.Context) error {
		if err := confirm(ctx); err != nil {
			return err
		}
		for _, attempt := range attempts {
			live, err := s.admission(ctx, t, s.jobUID, attempt.PodName, attempt.PodUID)
			if err != nil {
				return err
			}
			if live == nil || *live != attempt {
				return jobledger.ErrStale
			}
		}
		return ctx.Err()
	})
}

func jobLogWindowOpen(pod kubeobserve.Pod, now time.Time) bool {
	switch pod.Phase {
	case kubeobserve.PodPending, kubeobserve.PodRunning:
		return true
	case kubeobserve.PodFailed, kubeobserve.PodSucceeded:
		for _, container := range pod.ContainerStatuses {
			if container.Name != "app" || container.State != kubeobserve.ContainerTerminated || container.Termination == nil {
				continue
			}
			finished := container.Termination.FinishedAt
			return finished != nil && !finished.After(now) && now.Sub(*finished) < observationregistry.WorkloadProofLifetime
		}
	}
	return false
}

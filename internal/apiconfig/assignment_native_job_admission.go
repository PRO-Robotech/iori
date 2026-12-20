// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/jobadmission"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

func (r installedNativeJobRuntime) jobAdmission(ctx context.Context) (http.Handler, error) {
	token, err := r.config.effectCredential(ctx)
	if err != nil {
		return nil, err
	}
	actor, err := kubeobserve.ManagedHTTPSProjectedWriter(token)
	if err != nil || actor.Username != r.config.tokenScope.writerUsername() || !jwsv1.ValidJTI(actor.UID) {
		return nil, errors.New("native Job admission requires the installed controller writer UID")
	}
	writer := jobadmission.Identity{Username: actor.Username, UID: actor.UID}
	statusWriter := jobadmission.Identity{Username: kubeobserve.NativeJobPodCreator, UID: r.creatorUID}
	handler, err := jobadmission.NewInstalledJobAdmission(jobadmission.InstalledJobAdmissionConfig{
		Writer: writer, StatusWriter: statusWriter, RetainNamespace: r.ledger.RetainsNativeJobNamespace,
		Resolve: func(ctx context.Context, slot jobledger.Slot) (jobadmission.Config, error) {
			reservation, err := r.ledger.ReadSlot(ctx, slot)
			if err != nil {
				return jobadmission.Config{}, err
			}
			if reservation == nil || reservation.Ticket.Slot != slot || !r.ownsJob(reservation.Ticket) {
				return jobadmission.Config{}, jobledger.ErrDenied
			}
			activation, err := r.ledger.ReadNativePodAdmission(ctx, slot.Namespace, slot.NamespaceUID)
			if err != nil || activation == nil || activation.Admission.CreatorUID != r.creatorUID {
				return jobadmission.Config{}, jobledger.ErrUnavailable
			}
			labels := map[string]string{assignmentWorkloadEnvironmentLabel: reservation.Ticket.Key.Address.EnvironmentID}
			backend, err := r.backend(slot.Namespace, kubeobserve.UID(slot.NamespaceUID), labels)
			if err != nil {
				return jobadmission.Config{}, err
			}
			if err := backend.VerifyNamespace(ctx, slot); err != nil {
				return jobadmission.Config{}, err
			}
			return jobadmission.Config{InstallationID: "iori-mvp", ClusterID: slot.ClusterID, Namespace: slot.Namespace,
				NamespaceUID: slot.NamespaceUID, SentinelImage: r.config.config.DormantImage, MatchLabels: labels,
				Writer: writer, StatusWriter: statusWriter, Reservations: r.ledger,
				NamespaceVerifier: backend, RunTemplates: r.readPlans, ProtectedLaunch: true}, nil
		},
	})
	if err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if !ownerhttp.MatchesKubernetesWebhookURL(req.URL, kubeobserve.NativeJobAdmissionPath) {
			http.NotFound(w, req)
			return
		}
		handler.ServeHTTP(w, req)
	}), nil
}

func (r installedNativeJobRuntime) ownsJob(ticket jobledger.Ticket) bool {
	scope := ticket.Scope
	return scope.InstallationID == "iori-mvp" && scope.OwnerID == "native-jobs" && scope.TargetID == "native-jobs" &&
		scope.Address.AccountID == ticket.Slot.Namespace && scope.Address.AccountID != r.home && scope.Address == ticket.Key.Address &&
		ticket.Slot.ClusterID == "iori-kind" && ticket.Slot.Name == jobledger.JobName(ticket.Key) && scope.InstallationID == ticket.Key.InstallationID &&
		ticket.ControllerID == r.controller && ticket.Pair.Generation == 1
}

func (w *loadedAssignmentInstallationWorkload) mountNativeJobAdmission(handler http.Handler) (http.Handler, error) {
	if w.nativeJobRuntime == nil {
		return handler, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	jobs, err := w.nativeJobRuntime.jobAdmission(ctx)
	if err != nil {
		return nil, err
	}
	pods, err := w.nativeJobRuntime.podAdmission()
	if err != nil {
		return nil, err
	}
	handler = mountEffectReaderPath(handler, kubeobserve.NativeJobAdmissionPath, jobs)
	handler = mountEffectReaderPath(handler, kubeobserve.NativeJobPodMutationPath, pods)
	return mountEffectReaderPath(handler, kubeobserve.NativeJobPodAdmissionPath, pods), nil
}

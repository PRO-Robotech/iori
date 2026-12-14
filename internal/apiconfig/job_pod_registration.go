// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/jobadmission"
	"github.com/PRO-Robotech/iori/internal/jobeffectapi"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

func (cfg jobEffectConfiguration) installPodRegistration(ctx context.Context, reader *http.Server, scope jobledger.Scope,
	journal *jobledger.Postgres, plans jobadmission.RunTemplateVerifier) error {
	registration := cfg.PodRegistration
	slot := jobledger.Slot{ClusterID: cfg.Slot.ClusterID, Namespace: cfg.Slot.AccountID,
		NamespaceUID: cfg.Slot.NamespaceUID, Name: cfg.Slot.AccountID}
	if err := journal.CheckPodAdmissionActivation(ctx, scope, slot, registration.ActivationID, registration.AdmissionProfileDigest); err != nil {
		return errors.New("Job Pod registration coverage could not be confirmed")
	}
	budget := min(cfg.Timeout.Value(), 2*time.Second)
	roots, err := LoadRoots(cfg.Kubernetes.CAFile)
	if err != nil {
		return err
	}
	native, err := jobledger.NewKubernetesBackend(slot.ClusterID, kubeobserve.JobArbiterConfig{
		Config: kubeobserve.Config{Origin: cfg.Kubernetes.Origin, RootCAs: roots, Namespace: slot.Namespace,
			MatchLabels: cfg.Slot.SelectorLabels, Credentials: effectTokenFile(cfg.Kubernetes.ReadTokenFile, true), Timeout: budget},
		NamespaceUID: kubeobserve.UID(slot.NamespaceUID), SentinelImage: cfg.Kubernetes.SentinelImage,
	})
	if err != nil {
		return err
	}
	registrar, err := jobadmission.NewPodRegistrationOwner(jobadmission.PodRegistrationConfig{
		Scope: scope, ClusterID: slot.ClusterID, NamespaceUID: slot.NamespaceUID, ControllerID: cfg.Controller.ID,
		ActivationID: registration.ActivationID, AdmissionProfileDigest: registration.AdmissionProfileDigest,
	}, journal, native, plans)
	if err != nil {
		return err
	}
	handler, err := jobeffectapi.NewJobPodRegistrationHandler(registration.PeerURI, budget, registrar)
	if err != nil {
		return err
	}
	readback := reader.Handler
	reader.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.EscapedPath() == jobeffectapi.JobPodRegistrationPath {
			handler.ServeHTTP(w, r)
			return
		}
		readback.ServeHTTP(w, r)
	})
	return nil
}

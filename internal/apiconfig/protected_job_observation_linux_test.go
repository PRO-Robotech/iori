//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func TestProtectedJobObservationUsesDedicatedReadAuthority(t *testing.T) {
	const installation, issuer = "installation-a", "https://kaname.test"
	endpoint := vaultkv.Endpoint{Origin: "https://vault.test", KVMount: "iori", Namespace: "tenant", AuthMode: vaultkv.AuthProtectedOAuth}
	for _, tc := range []struct {
		name   string
		change func(*protectedWorkloadObservation)
	}{
		{name: "one protected Job with independent material identity"},
		{name: "Deployment credential in Job mode", change: func(cfg *protectedWorkloadObservation) {
			cfg.Controller.BearerFile = "/var/run/iori/controller-token"
		}},
		{name: "Deployment UID in Job slot", change: func(cfg *protectedWorkloadObservation) { cfg.Slot.DeploymentUID = "old-deployment" }},
		{name: "different Kubernetes authority for material", change: func(cfg *protectedWorkloadObservation) {
			cfg.Material.Kubernetes.Origin = "https://foreign-kube.test"
		}},
		{name: "Job and material reads share one credential", change: func(cfg *protectedWorkloadObservation) {
			cfg.Material.Kubernetes.ReadTokenFile = cfg.Kubernetes.TokenFile
		}},
		{name: "federated material belongs to another account", change: func(cfg *protectedWorkloadObservation) {
			cfg.Material.Subjects["account-a/iap-00000000000000001"] = "service_account:foreign"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := protectedWorkloadObservation{TargetID: "jobs-12", ServiceAccountID: "subject-a", ClientID: "federation-key",
				Slot: effectSlot{AccountID: "account-a", ProjectID: "project-a", ApplicationID: "iap-00000000000000001",
					EnvironmentID: "ien-00000000000000001", ClusterID: "cluster-a", ComponentID: "job-a"},
				Job:        &protectedJobObservation{OwnerID: "job-owner", ControllerID: "controller-a"},
				Kubernetes: effectKubernetes{Origin: "https://kube.test", TokenFile: "/var/run/iori/pod-read"},
				Render:     effectRendering{ReadOnlyRootFilesystem: true},
				Material: workloadPlanMaterialAuthority{ClusterID: "cluster-a", VaultOrigin: endpoint.Origin, VaultNamespace: endpoint.Namespace,
					Issuer: issuer, KeyID: "federation-key", ProtectedOwnerOrigin: "https://delivery.test",
					Kubernetes: workloadKubernetesReader{Origin: "https://kube.test", ReadTokenFile: "/var/run/iori/material-read"},
					Subjects:   map[string]string{"account-a/iap-00000000000000001": "service_account:subject-a"}}}
			if tc.change != nil {
				tc.change(&cfg)
			}
			if err := cfg.validateJob(installation, issuer, endpoint, time.Second); (err == nil) != (tc.change == nil) {
				t.Fatalf("unexpected Job observation configuration validation: %v", err)
			}
			if cfg.jobTargetID() != cfg.TargetID {
				t.Fatal("Job proof did not pin the Job target")
			}
			cfg.Job = nil
			if cfg.jobTargetID() != "" {
				t.Fatal("Deployment mode inherited a Job target")
			}
		})
	}
}

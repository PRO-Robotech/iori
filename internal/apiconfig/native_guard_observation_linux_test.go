// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"errors"
	"testing"

	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

func TestNativeGuardRequiresInstalledWorkloadObservationSource(t *testing.T) {
	direct := workloadKubernetesReader{Origin: "https://kubernetes.default.svc", ReadTokenFile: "/run/kube-token"}
	for _, tc := range []struct {
		name string
		cfg  nativeVaultWorkloadObservation
	}{
		{name: "no source"},
		{name: "legacy source", cfg: nativeVaultWorkloadObservation{Kubernetes: direct}},
		{name: "mixed sources", cfg: nativeVaultWorkloadObservation{WorkloadFenceConfigFile: installedWorkloadFenceFile, Kubernetes: direct}},
		{name: "foreign fence file", cfg: nativeVaultWorkloadObservation{WorkloadFenceConfigFile: "/tmp/fence.json"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.cfg.workloadSource(WithProxyAPIs(t.Context()), "installation", "cluster"); !errors.Is(err, workloadfence.ErrInvalid) {
				t.Fatalf("invalid observation source accepted: %v", err)
			}
		})
	}
	cfg := nativeVaultWorkloadObservation{WorkloadFenceConfigFile: installedWorkloadFenceFile}
	if err := cfg.validateWorkloadSource(); err != nil {
		t.Fatalf("registered workload observation source rejected: %v", err)
	}
}

func TestNativeGuardSelectsOnlyTheAdmittedPodScope(t *testing.T) {
	observation := &nativeWorkloadObservation{
		installation: "home", cluster: "cluster", endpoint: vaultkv.Endpoint{Namespace: "bao"},
		profile: protectedObservationProfile{VaultAudience: "vault-audience"},
		config:  nativeVaultWorkloadObservation{SubjectTokenAudience: "profile-audience"},
	}
	read := nativeDeploymentRead{nativeWorkloadObservation: observation, witness: launchadmission.DeploymentPodWitness{
		Candidate: launchadmission.DeploymentPodCandidate{
			Query: launchadmission.DirectDeploymentApprovalQuery{Namespace: "account", ServiceAccount: "app", EnvironmentID: "staging",
				ProfileID: "profile", ProfileDigest: "profile-digest", LaunchPlanDigest: "launch-digest", AssignmentGeneration: "1", Revision: "2",
				ReplicaSetUID: "replica-set"},
			PodName: "workload", PodUID: "pod", AdmissionUID: "admission",
		},
		ProjectID: "project", TargetID: "workloads", ComponentID: "web", ProtectedTargetsDigest: "targets-digest",
		NamespaceUID: "namespace", ServiceAccountUID: "workload-sa", DeploymentUID: "deployment",
		KanameServiceAccountID: "iam-sa", KanameClientID: "oauth-client",
	}}
	approval := workloadgrant.Approval{
		Scope: workloaddelivery.Scope{InstallationID: "home", ClusterID: "cluster", AccountID: "account", ProjectID: "project",
			ApplicationID: "app", EnvironmentID: "staging", ComponentID: "web", NamespaceUID: "namespace", ServiceAccountUID: "workload-sa",
			ProfileID: "profile", ProfileDigest: "profile-digest", LaunchPlanDigest: "launch-digest", VaultNamespace: "bao",
			AssignmentGeneration: "1", Revision: "2"},
		Query:   workloadgrant.ApprovalQuery{PodName: "workload", PodUID: "pod"},
		AuditID: "admission", PodOwnerUID: "replica-set", RootControllerUID: "deployment",
		FenceTargetID: "workloads", ProtectedTargetsDigest: "targets-digest",
		ServiceAccountID: "iam-sa", ClientID: "oauth-client", ProfileTokenAudience: "profile-audience", VaultAudience: "vault-audience",
	}
	if !read.matchesApproval(approval) {
		t.Fatal("admitted Pod denied")
	}
	for name, change := range map[string]func(*workloadgrant.Approval){
		"sibling environment":    func(a *workloadgrant.Approval) { a.Scope.EnvironmentID = "production" },
		"recreated Pod":          func(a *workloadgrant.Approval) { a.Query.PodUID = "new-pod" },
		"recreated SA":           func(a *workloadgrant.Approval) { a.Scope.ServiceAccountUID = "new-sa" },
		"replacement replica":    func(a *workloadgrant.Approval) { a.PodOwnerUID = "new-replica-set" },
		"changed spec revision":  func(a *workloadgrant.Approval) { a.Scope.Revision = "3" },
		"changed Kaname client":  func(a *workloadgrant.Approval) { a.ClientID = "new-client" },
		"different Vault tenant": func(a *workloadgrant.Approval) { a.Scope.VaultNamespace = "other" },
		"different audience":     func(a *workloadgrant.Approval) { a.VaultAudience = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			modified := approval
			change(&modified)
			if read.matchesApproval(modified) {
				t.Fatal("different scope accepted")
			}
		})
	}
}

//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func TestStockScopedGuardMountsOnlyTheCompleteDeployment(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, dir)
	var serial int64 = 110
	owner := func(label, peer string) ReadOwner {
		serial++
		return ReadOwner{Origin: "https://" + label + ".site.test", PeerURI: "spiffe://site.test/" + peer,
			TLS: effectTestCertificate(t, dir, ca, caKey, label, "spiffe://site.test/"+label, x509.ExtKeyUsageClientAuth, serial)}
	}
	digest := "sha256:" + strings.Repeat("a", 64)
	target := scopedObservationTarget{AccountID: "account-a", ProjectID: "project-a", ApplicationID: "iap-00000000000000001",
		EnvironmentID: "ien-00000000000000001", ClusterID: "cluster-a", ControllerID: "controller-a",
		WorkloadTargetID: "workloads-a", ComponentID: "worker"}
	endpoint := vaultkv.Endpoint{Origin: "https://vault.site.test", KVMount: "config", AuthMode: vaultkv.AuthProtectedOAuth}
	proofKey := VaultRoleKey{Issuer: "delivery-a", KeyID: "delivery-key", PublicKey: scopedProjectionPublicKey(106)}
	proofProfile := scopedWorkloadPlanConfig{
		Target: target, Proof: scopedGuardProofConfig{ProfileID: "profile-a", ProfileDigest: digest, Audience: "delivery-route", Key: proofKey},
		VaultOrigin: endpoint.Origin, KVMount: endpoint.KVMount, VaultAudience: "https://vault.site.test/workload", KanameIssuer: "https://iam.site.test",
	}
	proofs, err := proofProfile.loadProof("iori-a")
	if err != nil {
		t.Fatal(err)
	}
	cfg := vaultWorkloadRouteConfiguration{
		InstallationID: "iori-a", KanameIssuer: proofProfile.KanameIssuer, Timeout: Duration(time.Second),
		Kaname: KanameAdmission{Audience: proofProfile.VaultAudience}, Proof: vaultWorkloadRouteProof{Key: proofKey},
		Observation: protectedWorkloadObservation{
			TargetID: target.WorkloadTargetID, WorkloadOwnerID: "effect-a", ServiceAccountID: "service-a", ClientID: "client-a",
			Slot: effectSlot{AccountID: target.AccountID, ProjectID: target.ProjectID, ApplicationID: target.ApplicationID,
				EnvironmentID: target.EnvironmentID, ClusterID: target.ClusterID, ComponentID: target.ComponentID,
				NamespaceUID: "e6c6d419-cdcc-4e3d-87a7-c9cd99afe1a3", ServiceAccountUID: "0726ff8f-62fa-4a7b-9123-336503d436b2",
				DeploymentName: "worker", DeploymentUID: "fba95977-875b-4d19-8cf2-ceed858996f5", SelectorLabels: map[string]string{"slot": "a"}},
			Controller: effectController{ID: target.ControllerID, Connection: owner("guard-to-api", "private-api"),
				PrivateAudience: "private-iori", BearerFile: writeFile(t, dir, "guard.token", []byte("dedicated-token"), 0400)},
			Kubernetes: effectKubernetes{Origin: "https://kubernetes.site.test", CAFile: ca,
				TokenFile: writeFile(t, dir, "pod.token", []byte("pod-read-credential"), 0400)},
			Audit: nativeWorkloadAudit{Path: writeFile(t, dir, "audit.jsonl", nil, 0440), WebhookName: "launch.iori.test",
				PodCreator: "system:serviceaccount:kube-system:replicaset-controller"},
			Render: effectRendering{CarrierImage: "registry.test/images/launcher@sha256:" + strings.Repeat("b", 64),
				ReadOnlyRootFilesystem: true, RuntimeClassName: "observed", RunAsUser: 1000, RunAsGroup: 1000},
			Registry: registryOwnerUpstream{Origin: "https://registry.test", CAFile: ca},
		},
		ScopedObservation: &vaultWorkloadRemoteScope{
			Slot: "deployment-slot",
			Opening: scopedObservationOpeningConfig{CoordinatorURI: "spiffe://site.test/guard-to-api", IssuerURI: "spiffe://site.test/opening-issuer",
				KeyID: "opening-key", PublicKey: scopedProjectionPublicKey(100), AuthoritySHA256: strings.Repeat("b", 64), Steps: scopedProjectionTestSteps()},
			Plan:    scopedRemotePlan{Owner: owner("guard-to-plan", "plan-server"), Layout: scopedPlanLayout{Before: 1, Material: 2, After: 3}},
			Profile: scopedRemoteProfile{Owner: owner("guard-to-profile", "profile-server"), Step: 4},
			Deployment: &scopedRemoteDeployment{Effect: owner("guard-to-effect", "effect-server"), Projection: owner("guard-to-projection", "projection-server"),
				Pod: scopedRemotePod{Step: 17, Receipt: scopedPlanReceiptConfig{OwnerURI: "spiffe://site.test/guard-receipt", KeyID: "guard-key",
					SeedFile: writeFile(t, dir, "pod.seed", bytes.Repeat([]byte{105}, ed25519.SeedSize), 0400)}}},
		},
	}
	mounted, closeMounted, err := cfg.openRemoteGuardObservation(endpoint, endpoint, nil, nil, proofs, nil)
	if err != nil || mounted == nil || closeMounted == nil {
		t.Fatalf("stock Guard failed to assemble its installed contract: %v", err)
	}
	closeMounted()
	cfg.ScopedObservation.Deployment.Pod.Step = 16
	mounted, closeMounted, err = cfg.openRemoteGuardObservation(endpoint, endpoint, nil, nil, proofs, nil)
	if err == nil || mounted != nil || closeMounted != nil {
		t.Fatal("stock Guard mounted a Pod under a different graph step")
	}
}

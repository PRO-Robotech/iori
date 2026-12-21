// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package scopedruntime

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestPodEvidenceMatchesExactProofAndCommitsFreshVersions(t *testing.T) {
	approval := workloadgrant.Approval{
		Query: workloadgrant.ApprovalQuery{PodName: "pod-a", PodUID: "pod-uid"},
		Scope: workloaddelivery.Scope{AccountID: "account-a", ApplicationID: "iap-00000000000000001",
			NamespaceUID: "namespace-uid", ServiceAccountUID: "account-uid"},
		PodOwnerUID: "replicaset-uid", RootControllerUID: "deployment-uid", AuditID: "create-audit",
	}
	birth := kubeobserve.AdmittedPodProvenance{
		PodProvenance: kubeobserve.PodProvenance{
			Pod: kubeobserve.Pod{Name: "pod-a", Namespace: "account-a", UID: "pod-uid",
				ServiceAccountName: "iap-00000000000000001", ResourceVersion: "1"},
			NamespaceUID: "namespace-uid", ServiceAccountUID: "account-uid",
			Controller: kubeobserve.OwnerReference{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "replica-a", UID: "replicaset-uid", Controller: true},
			Deployment: kubeobserve.DeploymentProvenance{Name: "deployment-a", UID: "deployment-uid",
				ResourceVersion: "2", ReplicaSetResourceVersion: "3"},
			TemplateDigest: "template-digest",
		},
		AuditID: "create-audit", CompletedAt: time.Now(),
	}
	evidence := EvidenceFromBirth(birth)
	raw, err := json.Marshal(evidence)
	var transported PodEvidence
	if err != nil || json.Unmarshal(raw, &transported) != nil || transported != evidence {
		t.Fatalf("controller receipt lost authenticated Pod evidence: %v", err)
	}
	if !evidence.matches(approval) {
		t.Fatal("exact Pod birth no longer matches the checked proof")
	}
	digest, err := evidence.digest()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		edit  func(*PodEvidence)
		match bool
	}{
		{"Pod name", func(e *PodEvidence) { e.PodName = "other" }, false},
		{"Pod UID", func(e *PodEvidence) { e.PodUID = "other" }, false},
		{"namespace", func(e *PodEvidence) { e.Namespace = "other" }, false},
		{"namespace UID", func(e *PodEvidence) { e.NamespaceUID = "other" }, false},
		{"ServiceAccount", func(e *PodEvidence) { e.ServiceAccountName = "other" }, false},
		{"ServiceAccount UID", func(e *PodEvidence) { e.ServiceAccountUID = "other" }, false},
		{"ReplicaSet", func(e *PodEvidence) { e.ReplicaSet.UID = "other" }, false},
		{"Deployment", func(e *PodEvidence) { e.Deployment.UID = "other" }, false},
		{"CREATE audit", func(e *PodEvidence) { e.AuditID = "other" }, false},
		{"Pod version", func(e *PodEvidence) { e.PodResourceVersion = "9" }, true},
		{"ReplicaSet version", func(e *PodEvidence) { e.Deployment.ReplicaSetResourceVersion = "9" }, true},
		{"Deployment version", func(e *PodEvidence) { e.Deployment.ResourceVersion = "9" }, true},
		{"template shape", func(e *PodEvidence) { e.TemplateDigest = "other" }, true},
		{"CREATE timestamp", func(e *PodEvidence) { e.AuditCompletedAt = e.AuditCompletedAt.Add(time.Second) }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := evidence
			tc.edit(&changed)
			editedDigest, err := changed.digest()
			if err != nil || editedDigest == digest || changed.matches(approval) != tc.match {
				t.Fatalf("changed fact was accepted or omitted from digest: %v", err)
			}
		})
	}
}

func TestPodRenderInputRequiresExactPlanAndSignedTarget(t *testing.T) {
	key := workloadfence.Key{InstallationID: "install-a", OwnerID: "effect-a", TargetID: "workload-a",
		Address: store.Address{AccountID: "account-a", ProjectID: "project-a", ApplicationID: "iap-00000000000000001",
			EnvironmentID: "ien-00000000000000001"}}
	observer := &PodObserver{config: PodObserverConfig{Key: key, FederationAudience: "https://iam.site.test"}}
	approval := workloadgrant.Approval{
		Scope:     workloaddelivery.Scope{InstallationID: key.InstallationID, NamespaceUID: "namespace-uid", ServiceAccountUID: "sa-uid"},
		Query:     workloadgrant.ApprovalQuery{LaunchPlanDigest: "launch-new", MaterialDigest: "material-new"},
		ACLDigest: "acl-new", VaultAudience: "vault-audience", ProfileTokenAudience: "profile-audience",
	}
	scope := statusevidence.Scope{Address: key.Address, AssignmentGeneration: 4, SpecRevision: 7, ProtectedTargetsDigest: "targets-new"}
	buildPolicyDigest := sha256.Sum256(nil)
	pin := workloadobservation.ObservationTarget{Scope: scope, ClusterID: "cluster-a", ComponentID: "worker",
		WorkloadTargetID: key.TargetID, SpecDigest: "spec-new", NormalizationVersion: 3,
		TrustedBuildDigest: "sha256:" + hex.EncodeToString(buildPolicyDigest[:]),
		RenderTargetDigest: "sha256:" + hex.EncodeToString(buildPolicyDigest[:]), ProfileID: "profile-a", ProfileDigest: "profile-a-digest"}
	target := &ioriv1.ControllerTarget{ProtectedTargetsDigest: scope.ProtectedTargetsDigest,
		Current: &ioriv1.SpecSnapshot{Revision: 7, NormalizationVersion: 3, SpecDigest: pin.SpecDigest, Spec: &ioriv1.ApplicationSpec{}}}
	plan := &effectreadback.WorkloadPlan{Scope: scope, Target: store.FenceTarget{Kind: "workloads", TargetID: key.TargetID},
		ClusterID: pin.ClusterID, ComponentID: pin.ComponentID, ProfileID: pin.ProfileID, ProfileDigest: pin.ProfileDigest,
		LaunchPlanDigest: approval.Query.LaunchPlanDigest, ACLDigest: approval.ACLDigest, NamespaceUID: approval.Scope.NamespaceUID,
		ServiceAccountUID: approval.Scope.ServiceAccountUID, VaultAudience: approval.VaultAudience,
		DirectDelivery: &effectreadback.DirectDeliveryPlan{MaterialDigest: approval.Query.MaterialDigest,
			SubjectTokenAudience: approval.ProfileTokenAudience, FederationTokenAudience: observer.config.FederationAudience}}
	if !observer.matchesRenderInput(pin, approval, target, plan) {
		t.Fatal("point check rejected the exact rendering inputs")
	}
	for _, tc := range []struct {
		name string
		edit func(*workloadobservation.ObservationTarget, *ioriv1.ControllerTarget, *effectreadback.WorkloadPlan)
	}{
		{"different launch", func(_ *workloadobservation.ObservationTarget, _ *ioriv1.ControllerTarget, p *effectreadback.WorkloadPlan) {
			p.LaunchPlanDigest = "launch-old"
		}},
		{"different material", func(_ *workloadobservation.ObservationTarget, _ *ioriv1.ControllerTarget, p *effectreadback.WorkloadPlan) {
			p.DirectDelivery.MaterialDigest = "material-old"
		}},
		{"different generation", func(_ *workloadobservation.ObservationTarget, _ *ioriv1.ControllerTarget, p *effectreadback.WorkloadPlan) {
			p.Scope.AssignmentGeneration--
		}},
		{"different spec", func(_ *workloadobservation.ObservationTarget, t *ioriv1.ControllerTarget, _ *effectreadback.WorkloadPlan) {
			t.Current.SpecDigest = "spec-old"
		}},
		{"different trusted build", func(o *workloadobservation.ObservationTarget, _ *ioriv1.ControllerTarget, _ *effectreadback.WorkloadPlan) {
			o.TrustedBuildDigest = "changed-policy"
		}},
		{"missing signed render target", func(o *workloadobservation.ObservationTarget, _ *ioriv1.ControllerTarget, _ *effectreadback.WorkloadPlan) {
			o.RenderTargetDigest = ""
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opening, declaration, saved, direct := pin, proto.CloneOf(target), *plan, *plan.DirectDelivery
			saved.DirectDelivery = &direct
			tc.edit(&opening, declaration, &saved)
			if observer.matchesRenderInput(opening, approval, declaration, &saved) {
				t.Fatal("different rendering inputs matched")
			}
		})
	}
}

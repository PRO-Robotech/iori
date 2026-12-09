// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

func TestScopedGuardPodOpensExactDeploymentAndReceipt(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca, _ := writeTLSFiles(t, dir)
	encode := func(seed byte) string {
		public := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
		return base64.RawURLEncoding.EncodeToString(public)
	}
	target := scopedObservationTarget{AccountID: "account-a", ProjectID: "project-a", ApplicationID: "iap-00000000000000001",
		EnvironmentID: "ien-00000000000000001", ClusterID: "cluster-a", ControllerID: "controller-a",
		WorkloadTargetID: "deployment-target-a", ComponentID: "worker"}
	pod := scopedRemotePod{Step: 2, Receipt: scopedPlanReceiptConfig{OwnerURI: "spiffe://site.test/pod-receipt", KeyID: "pod-key",
		SeedFile: writeFile(t, dir, "pod.seed", bytes.Repeat([]byte{90}, ed25519.SeedSize), 0400)}}
	config := scopedObservationOpeningConfig{CoordinatorURI: "spiffe://site.test/guard", IssuerURI: "spiffe://site.test/iori",
		KeyID: "opening-key", PublicKey: encode(91), AuthoritySHA256: strings.Repeat("1", 64), Steps: []scopedObservationStepConfig{
			{Role: "projection", OwnerURI: "spiffe://site.test/projection-receipt", KeyID: "projection-key", PublicKey: encode(92)},
			{Role: "guard", OwnerURI: pod.Receipt.OwnerURI, KeyID: pod.Receipt.KeyID, PublicKey: encode(90), Predecessors: []int{1}},
		}}
	key := workloadfence.Key{InstallationID: "iori-a", OwnerID: "workload-owner", TargetID: target.WorkloadTargetID, Address: target.pin().Address}
	trust, public, err := config.load(key.InstallationID, target.pin())
	if err != nil {
		t.Fatal(err)
	}
	openings, err := workloadobservation.NewObservationOpeningVerifier(trust, public)
	if err != nil {
		t.Fatal(err)
	}
	const federation = "https://iam.site.test"
	proofs, err := (scopedWorkloadPlanConfig{Target: target, Proof: scopedGuardProofConfig{
		ProfileID: "profile-a", ProfileDigest: "sha256:" + strings.Repeat("a", 64), Audience: "delivery-proof",
		Key: VaultRoleKey{Issuer: "delivery-a", KeyID: "proof-key", PublicKey: encode(93)},
	}, VaultOrigin: "https://vault.site.test", KVMount: "config", VaultAudience: "https://vault.site.test/workload", KanameIssuer: federation}).loadProof(key.InstallationID)
	if err != nil {
		t.Fatal(err)
	}
	observation := protectedWorkloadObservation{TargetID: key.TargetID, WorkloadOwnerID: key.OwnerID,
		Slot: effectSlot{AccountID: target.AccountID, ProjectID: target.ProjectID, ApplicationID: target.ApplicationID, EnvironmentID: target.EnvironmentID,
			ClusterID: target.ClusterID, ComponentID: target.ComponentID, NamespaceUID: "e6c6d419-cdcc-4e3d-87a7-c9cd99afe1a3",
			ServiceAccountUID: "0726ff8f-62fa-4a7b-9123-336503d436b2", DeploymentName: "worker",
			DeploymentUID: "fba95977-875b-4d19-8cf2-ceed858996f5", SelectorLabels: map[string]string{"slot": "a"}},
		Kubernetes: effectKubernetes{Origin: "https://kubernetes.site.test", CAFile: ca,
			TokenFile: writeFile(t, dir, "pod.token", []byte("dedicated-token"), 0400)},
		Audit: nativeWorkloadAudit{Path: writeFile(t, dir, "audit.jsonl", nil, 0440), WebhookName: "launch.iori.test",
			PodCreator: "system:serviceaccount:kube-system:replicaset-controller"},
		Render: effectRendering{CarrierImage: "registry.test/images/launcher@sha256:" + strings.Repeat("b", 64),
			ReadOnlyRootFilesystem: true, RuntimeClassName: "observed", RunAsUser: 1000, RunAsGroup: 1000},
		Registry: registryOwnerUpstream{Origin: "https://registry.test", CAFile: ca},
	}
	claims := unusedPodClaimClient{}
	observer, closeObserver, err := pod.open(observation, key, federation, time.Second, proofs, openings, claims)
	if err != nil || observer == nil || closeObserver == nil {
		t.Fatalf("open scoped Guard Pod observer: %v", err)
	}
	closeObserver()

	badSeed := writeFile(t, dir, "wrong.seed", bytes.Repeat([]byte{94}, ed25519.SeedSize), 0400)
	shortSeed := writeFile(t, dir, "short.seed", []byte("short"), 0400)
	emptyToken := writeFile(t, dir, "empty.token", []byte("\n"), 0400)
	for _, test := range []struct {
		name   string
		change func(*scopedRemotePod, *protectedWorkloadObservation)
	}{
		{"missing step", func(p *scopedRemotePod, _ *protectedWorkloadObservation) { p.Step = 0 }},
		{"wrong role", func(p *scopedRemotePod, _ *protectedWorkloadObservation) { p.Step = 1 }},
		{"wrong receipt owner", func(p *scopedRemotePod, _ *protectedWorkloadObservation) {
			p.Receipt.OwnerURI = "spiffe://site.test/other"
		}},
		{"wrong receipt key ID", func(p *scopedRemotePod, _ *protectedWorkloadObservation) { p.Receipt.KeyID = "other-key" }},
		{"wrong receipt key", func(p *scopedRemotePod, _ *protectedWorkloadObservation) { p.Receipt.SeedFile = badSeed }},
		{"short receipt seed", func(p *scopedRemotePod, _ *protectedWorkloadObservation) { p.Receipt.SeedFile = shortSeed }},
		{"shared seed and token", func(p *scopedRemotePod, o *protectedWorkloadObservation) { p.Receipt.SeedFile = o.Kubernetes.TokenFile }},
		{"shared controller and token", func(_ *scopedRemotePod, o *protectedWorkloadObservation) {
			o.Controller.BearerFile = o.Kubernetes.TokenFile
		}},
		{"empty Kubernetes token", func(_ *scopedRemotePod, o *protectedWorkloadObservation) { o.Kubernetes.TokenFile = emptyToken }},
		{"Kubernetes origin has a path", func(_ *scopedRemotePod, o *protectedWorkloadObservation) { o.Kubernetes.Origin += "/api" }},
		{"missing audit source", func(_ *scopedRemotePod, o *protectedWorkloadObservation) { o.Audit.Path = "" }},
		{"different route target", func(_ *scopedRemotePod, o *protectedWorkloadObservation) { o.TargetID = "another-target" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			config, input := pod, observation
			test.change(&config, &input)
			if observer, release, err := config.open(input, key, federation, time.Second, proofs, openings, claims); err == nil || observer != nil || release != nil {
				t.Fatal("invalid scoped Guard Pod configuration accepted")
			}
		})
	}
	if observer, release, err := pod.open(observation, key, federation, time.Second, proofs, openings, claims, pod.Receipt.SeedFile); err == nil || observer != nil || release != nil {
		t.Fatal("scoped Guard Pod receipt seed reused by another owner credential")
	}
	if observer, release, err := pod.open(observation, key, federation, vaultkv.MaxOperationTime, proofs, openings, nil); err == nil || observer != nil || release != nil {
		t.Fatal("scoped Guard Pod observer opened without a claim handle")
	}
}

type unusedPodClaimClient struct{}

func (unusedPodClaimClient) Claim(context.Context, string, uint16, string, []workloadobservation.ObservationOutcome) (string, error) {
	return "", errors.New("configuration must not issue claims")
}

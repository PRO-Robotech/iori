// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strconv"
	"testing"

	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/podshape"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

type deploymentPodWitnessRead func(context.Context, string, string, string) ([]byte, error)

func (r deploymentPodWitnessRead) ReadDeploymentPodWitness(ctx context.Context, installationID, clusterID, podUID string) ([]byte, error) {
	return r(ctx, installationID, clusterID, podUID)
}

const witnessKanameServiceAccount = "sva0123456789abcdefg"
const witnessKanameClient = "soc0123456789abcdefg"

func TestApprovalObserverChecksDeploymentPodWitness(t *testing.T) {
	public, signing, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, foreignSigning, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name        string
		change      func(*testing.T, *provenanceFixture, *launchadmission.DeploymentPodWitness)
		foreignKey  bool
		missing     bool
		unavailable bool
		allowed     bool
	}{
		{name: "approved pending Pod", allowed: true},
		{name: "foreign installation", change: func(_ *testing.T, _ *provenanceFixture, w *launchadmission.DeploymentPodWitness) {
			w.InstallationID = "install-b"
		}},
		{name: "foreign cluster", change: func(_ *testing.T, _ *provenanceFixture, w *launchadmission.DeploymentPodWitness) {
			w.ClusterID = "cluster-b"
		}},
		{name: "foreign project", change: func(_ *testing.T, _ *provenanceFixture, w *launchadmission.DeploymentPodWitness) {
			w.ProjectID = "prj0123456789abcdefh"
		}},
		{name: "foreign registration", change: func(_ *testing.T, _ *provenanceFixture, w *launchadmission.DeploymentPodWitness) {
			w.KanameServiceAccountID = "sva0123456789abcdefh"
		}},
		{name: "foreign registered client", change: func(_ *testing.T, _ *provenanceFixture, w *launchadmission.DeploymentPodWitness) {
			w.KanameClientID = "soc0123456789abcdefh"
		}},
		{name: "stale assignment", change: func(_ *testing.T, _ *provenanceFixture, w *launchadmission.DeploymentPodWitness) {
			w.Candidate.Query.AssignmentGeneration = "6"
		}},
		{name: "stale revision", change: func(_ *testing.T, _ *provenanceFixture, w *launchadmission.DeploymentPodWitness) {
			w.Candidate.Query.Revision = "10"
		}},
		{name: "changed protected digest", change: func(_ *testing.T, _ *provenanceFixture, w *launchadmission.DeploymentPodWitness) {
			w.ProtectedTargetsDigest = provenanceDigest("9")
		}},
		{name: "replaced Pod", change: func(_ *testing.T, f *provenanceFixture, _ *launchadmission.DeploymentPodWitness) {
			f.pod["metadata"].(map[string]any)["uid"] = brokerUID("6")
		}},
		{name: "deleting Pod", change: func(_ *testing.T, f *provenanceFixture, _ *launchadmission.DeploymentPodWitness) {
			f.podDeleting = true
		}},
		{name: "replaced ReplicaSet", change: func(_ *testing.T, _ *provenanceFixture, w *launchadmission.DeploymentPodWitness) {
			w.Candidate.Query.ReplicaSetUID = brokerUID("6")
		}},
		{name: "foreign ReplicaSet ancestry", change: func(_ *testing.T, f *provenanceFixture, _ *launchadmission.DeploymentPodWitness) {
			f.replicaSetParentUID = brokerUID("6")
		}},
		{name: "changed persisted Pod shape", change: func(_ *testing.T, f *provenanceFixture, _ *launchadmission.DeploymentPodWitness) {
			f.unapprovedImage = true
		}},
		{name: "signed material differs from current approval", change: func(t *testing.T, f *provenanceFixture, w *launchadmission.DeploymentPodWitness) {
			metadata := f.pod["metadata"].(map[string]any)
			metadata["annotations"].(map[string]any)[workloaddelivery.MaterialDigestAnnotation] = provenanceDigest("9")
			w.Candidate.ShapeDigest = witnessPodShape(t, f)
		}},
		{name: "untrusted signer", foreignKey: true},
		{name: "missing witness", missing: true},
		{name: "unavailable witness reader", unavailable: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProvenanceFixture(t)
			f.forbidPodList = true
			witness := witnessForDeploymentPod(t, f)
			if tc.change != nil {
				tc.change(t, f, &witness)
			}
			key := signing
			if tc.foreignKey {
				key = foreignSigning
			}
			signed, err := launchadmission.SignDeploymentPodWitness(witness, key)
			if err != nil {
				t.Fatal(err)
			}
			cfg := f.config(t)
			cfg.ServiceAccountID, cfg.ClientID = witnessKanameServiceAccount, witnessKanameClient
			cfg.Audit, cfg.AuditWebhook, cfg.PodCreator = nil, "", ""
			reads := 0
			cfg.PodWitness = &DeploymentPodWitnessConfig{PublicKey: public,
				Reader: deploymentPodWitnessRead(func(_ context.Context, installationID, clusterID, podUID string) ([]byte, error) {
					reads++
					if installationID != cfg.Key.InstallationID || clusterID != cfg.ClusterID || podUID != f.query.PodUID {
						t.Fatalf("unexpected witness locator %q %q %q", installationID, clusterID, podUID)
					}
					if tc.unavailable {
						return nil, errors.New("witness store unavailable")
					}
					if tc.missing {
						return nil, nil
					}
					return signed, nil
				})}
			observer, err := NewApprovalObserver(cfg)
			if err != nil {
				t.Fatal(err)
			}
			got, err := observer.ObserveDelivery(t.Context(), f.query)
			if reads != 1 || (got != nil) != tc.allowed || errors.Is(err, ErrApprovalUnavailable) != tc.unavailable ||
				(!tc.unavailable && err != nil) {
				t.Fatalf("approval = %#v, error = %v, witness reads = %d", got, err, reads)
			}
			if tc.allowed && (got.Query != f.query || got.AuditID != witness.Candidate.AdmissionUID ||
				got.PodOwnerUID != witness.Candidate.Query.ReplicaSetUID || got.RootControllerUID != witness.DeploymentUID ||
				got.Scope.NamespaceUID != witness.NamespaceUID || got.Scope.ServiceAccountUID != witness.ServiceAccountUID ||
				f.fenceReads != 2 || f.projectionReads != 2) {
				t.Fatalf("approved Pod returned different evidence: %#v", got)
			}
		})
	}
}

func TestApprovalObserverSelectsOneTrustedCreateSource(t *testing.T) {
	f := newProvenanceFixture(t)
	cfg := f.config(t)
	witness := DeploymentPodWitnessConfig{PublicKey: make(ed25519.PublicKey, ed25519.PublicKeySize),
		Reader: deploymentPodWitnessRead(func(_ context.Context, _, _, _ string) ([]byte, error) {
			t.Fatal("unexpected witness read")
			return nil, nil
		})}
	cfg.PodWitness = &witness
	if _, err := NewApprovalObserver(cfg); !errors.Is(err, ErrApprovalUnavailable) {
		t.Fatalf("accepted both witness and audit sources: %v", err)
	}
	cfg.Audit, cfg.AuditWebhook, cfg.PodCreator = nil, "", ""
	reader := witness.Reader
	witness.Reader = deploymentPodWitnessRead(nil)
	if _, err := NewApprovalObserver(cfg); !errors.Is(err, ErrApprovalUnavailable) {
		t.Fatalf("accepted an uninstalled witness reader: %v", err)
	}
	witness.Reader, witness.PublicKey = reader, nil
	if _, err := NewApprovalObserver(cfg); !errors.Is(err, ErrApprovalUnavailable) {
		t.Fatalf("accepted a witness reader without a signing key: %v", err)
	}
}

func witnessForDeploymentPod(t *testing.T, f *provenanceFixture) launchadmission.DeploymentPodWitness {
	t.Helper()
	scope, address := f.plan.Scope, f.key.Address
	return launchadmission.DeploymentPodWitness{
		Candidate: launchadmission.DeploymentPodCandidate{
			Query: launchadmission.DirectDeploymentApprovalQuery{
				Namespace: address.AccountID, ServiceAccount: address.ApplicationID, EnvironmentID: address.EnvironmentID,
				ReplicaSetName: "worker-blue-b28f", ReplicaSetUID: brokerUID("5"),
				ProfileID: f.plan.ProfileID, ProfileDigest: f.plan.ProfileDigest, LaunchPlanDigest: f.plan.LaunchPlanDigest,
				AssignmentGeneration: strconv.FormatInt(scope.AssignmentGeneration, 10), Revision: strconv.FormatInt(scope.SpecRevision, 10),
			},
			PodName: f.query.PodName, PodUID: f.query.PodUID, AdmissionUID: brokerUID("9"),
			ShapeDigest: witnessPodShape(t, f), Creator: provenanceCreator, CreatorUID: brokerUID("c"),
		},
		InstallationID: f.key.InstallationID, ClusterID: f.plan.ClusterID, ProjectID: address.ProjectID,
		TargetID: f.key.TargetID, ComponentID: f.plan.ComponentID, ProtectedTargetsDigest: scope.ProtectedTargetsDigest,
		NamespaceUID: f.namespaceUID, ServiceAccountUID: f.serviceAccountUID, DeploymentUID: f.replicaSetParentUID,
		KanameServiceAccountID: witnessKanameServiceAccount, KanameClientID: witnessKanameClient,
	}
}

func witnessPodShape(t *testing.T, f *provenanceFixture) string {
	t.Helper()
	raw, err := json.Marshal(f.pod)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := podshape.FinalCreate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

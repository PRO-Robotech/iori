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
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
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
						t.Errorf("unexpected witness locator %q %q %q", installationID, clusterID, podUID)
						return nil, ErrApprovalUnavailable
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

func TestApprovalObserverConfirmsWitnessedDeploymentPodRemotely(t *testing.T) {
	public, signing, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name          string
		missing       bool
		matched       bool
		confirmErr    error
		wantConfirmed bool
		wantErr       error
	}{
		{name: "confirmed", matched: true, wantConfirmed: true},
		{name: "persisted Pod differs"},
		{name: "unconfirmed controller result", matched: true, confirmErr: ErrApprovalDenied, wantErr: ErrApprovalUnavailable},
		{name: "no signed CREATE witness", missing: true, matched: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProvenanceFixture(t)
			f.onKubeRead = func(path string) { t.Errorf("unexpected local Kubernetes read %s", path) }
			witness := witnessForDeploymentPod(t, f)
			signed, err := launchadmission.SignDeploymentPodWitness(witness, signing)
			if err != nil {
				t.Fatal(err)
			}
			cfg := f.config(t)
			cfg.ServiceAccountID, cfg.ClientID = witnessKanameServiceAccount, witnessKanameClient
			cfg.Audit, cfg.AuditWebhook, cfg.PodCreator = nil, "", ""
			calls := 0
			cfg.PodWitness = &DeploymentPodWitnessConfig{PublicKey: public,
				Reader: deploymentPodWitnessRead(func(context.Context, string, string, string) ([]byte, error) {
					if tc.missing {
						return nil, nil
					}
					return signed, nil
				}),
				Confirm: func(_ context.Context, q kubeobserve.PodProvenanceQuery, launch *deploymentrender.ApprovedLaunch) (bool, error) {
					calls++
					candidate := witness.Candidate
					want := kubeobserve.PodProvenanceQuery{Name: f.query.PodName, UID: kubeobserve.UID(f.query.PodUID),
						ServiceAccountName: f.key.Address.ApplicationID, ServiceAccountUID: kubeobserve.UID(witness.ServiceAccountUID),
						Owner: kubeobserve.OwnerReference{APIVersion: "apps/v1", Kind: "ReplicaSet", Controller: true,
							Name: candidate.Query.ReplicaSetName, UID: kubeobserve.UID(candidate.Query.ReplicaSetUID)},
						FinalCreateDigest: candidate.ShapeDigest}
					if q != want || !launch.IsDeployment(cfg.Kubernetes.Deployment.Name, witness.DeploymentUID) ||
						f.projectionReads != 1 || f.fenceReads != 1 {
						t.Fatalf("confirmation received a different Deployment Pod or ran outside the opening checks: %+v", q)
					}
					return tc.matched, tc.confirmErr
				}}
			if _, err := NewApprovalObserver(cfg); !errors.Is(err, ErrApprovalUnavailable) {
				t.Fatalf("accepted both the local transport and remote confirmation: %v", err)
			}
			cfg.Kubernetes.Config = kubeobserve.Config{Namespace: cfg.Kubernetes.Namespace, MatchLabels: cfg.Kubernetes.MatchLabels}
			observer, err := NewApprovalObserver(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer observer.CloseIdleConnections()
			got, err := observer.ObserveDelivery(t.Context(), f.query)
			if (got != nil) != tc.wantConfirmed || !errors.Is(err, tc.wantErr) || (calls == 0) != tc.missing || calls > 1 {
				t.Fatalf("approval = %#v, error = %v, confirmations = %d", got, err, calls)
			}
			if got != nil && (got.AuditID != witness.Candidate.AdmissionUID || got.PodOwnerUID != witness.Candidate.Query.ReplicaSetUID ||
				got.RootControllerUID != witness.DeploymentUID || f.projectionReads != 2 || f.fenceReads != 2) {
				t.Fatalf("approval did not retain the exact CREATE evidence and closing checks: %#v", got)
			}
		})
	}
}

func TestApprovalObserverJoinsDeploymentWitnessAndOpeningProjection(t *testing.T) {
	public, signing, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name               string
		wrongScope         bool
		missingProjection  bool
		unavailableWitness bool
	}{
		{name: "both confirmed"},
		{name: "witness scope does not match", wrongScope: true},
		{name: "opening projection missing", missingProjection: true},
		{name: "missing projection does not hide unavailable witness", missingProjection: true, unavailableWitness: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProvenanceFixture(t)
			f.forbidPodList = true
			witness := witnessForDeploymentPod(t, f)
			if tc.wrongScope {
				witness.TargetID = "other-target"
			}
			signed, err := launchadmission.SignDeploymentPodWitness(witness, signing)
			if err != nil {
				t.Fatal(err)
			}
			var projectionReads, kubeReads atomic.Int32
			projectionStarted, witnessStarted := make(chan struct{}), make(chan struct{})
			projectionReturned, witnessReturned := make(chan struct{}), make(chan struct{})
			f.onKubeRead = func(path string) {
				if projectionReads.Load() != 1 {
					t.Errorf("live read %s escaped the ACL bracket", path)
				}
				select {
				case <-projectionReturned:
				default:
					t.Errorf("live read %s began before the opening ACL returned", path)
				}
				select {
				case <-witnessReturned:
				default:
					t.Errorf("live read %s began before the witness returned", path)
				}
				kubeReads.Add(1)
			}
			cfg := f.config(t)
			cfg.ServiceAccountID, cfg.ClientID = witnessKanameServiceAccount, witnessKanameClient
			cfg.Audit, cfg.AuditWebhook, cfg.PodCreator = nil, "", ""
			cfg.Projection = workloadProjectionSourceFunc(func(ctx context.Context, query WorkloadProjectionQuery) (*WorkloadProjection, error) {
				if projectionReads.Add(1) == 1 {
					close(projectionStarted)
					defer close(projectionReturned)
					if err := waitForDeploymentWitnessRead(ctx, witnessStarted); err != nil {
						return nil, err
					}
					if tc.missingProjection {
						return nil, nil
					}
				} else if reads := kubeReads.Load(); reads != 10 {
					t.Errorf("closing ACL began after %d live reads, want 10", reads)
				}
				return f.ReadWorkloadProjection(ctx, query)
			})
			cfg.PodWitness = &DeploymentPodWitnessConfig{PublicKey: public,
				Reader: deploymentPodWitnessRead(func(ctx context.Context, _, _, _ string) ([]byte, error) {
					close(witnessStarted)
					defer close(witnessReturned)
					if err := waitForDeploymentWitnessRead(ctx, projectionStarted); err != nil {
						return nil, err
					}
					if tc.unavailableWitness {
						if err := waitForDeploymentWitnessRead(ctx, projectionReturned); err != nil {
							return nil, err
						}
						return nil, errors.New("witness unavailable")
					}
					return signed, nil
				})}
			observer, err := NewApprovalObserver(cfg)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			got, err := observer.ObserveDelivery(ctx, f.query)
			allowed := !tc.wrongScope && !tc.missingProjection
			wantProjections, wantKube := int32(1), int32(0)
			if allowed {
				wantProjections, wantKube = 2, 10
			}
			if (got != nil) != allowed || (err != nil) != tc.unavailableWitness ||
				(tc.unavailableWitness && !errors.Is(err, ErrApprovalUnavailable)) || ctx.Err() != nil ||
				projectionReads.Load() != wantProjections || kubeReads.Load() != wantKube {
				t.Fatalf("approved=%t, error=%v, projections=%d, live reads=%d", got != nil, err, projectionReads.Load(), kubeReads.Load())
			}
		})
	}
}

func TestApprovalObserverCancelsDeploymentWitnessAndOpeningProjection(t *testing.T) {
	for _, tc := range []struct {
		name           string
		projectionFail bool
		witnessFail    bool
	}{
		{name: "projection failure cancels witness", projectionFail: true},
		{name: "witness failure cancels projection", witnessFail: true},
		{name: "request cancellation reaches both"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProvenanceFixture(t)
			f.onKubeRead = func(path string) { t.Errorf("unexpected live read %s", path) }
			cfg := f.config(t)
			cfg.ServiceAccountID, cfg.ClientID = witnessKanameServiceAccount, witnessKanameClient
			cfg.Audit, cfg.AuditWebhook, cfg.PodCreator = nil, "", ""
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			projectionStarted, witnessStarted := make(chan struct{}), make(chan struct{})
			var canceled atomic.Int32
			waitForCancel := func(ctx context.Context) error {
				<-ctx.Done()
				canceled.Add(1)
				return ctx.Err()
			}
			cancelRequest := !tc.projectionFail && !tc.witnessFail
			cfg.Projection = workloadProjectionSourceFunc(func(ctx context.Context, _ WorkloadProjectionQuery) (*WorkloadProjection, error) {
				close(projectionStarted)
				if !tc.witnessFail {
					if err := waitForDeploymentWitnessRead(ctx, witnessStarted); err != nil {
						return nil, err
					}
				}
				if tc.projectionFail {
					return nil, errors.New("projection unavailable")
				}
				if cancelRequest {
					cancel()
				}
				return nil, waitForCancel(ctx)
			})
			cfg.PodWitness = &DeploymentPodWitnessConfig{PublicKey: make(ed25519.PublicKey, ed25519.PublicKeySize),
				Reader: deploymentPodWitnessRead(func(ctx context.Context, _, _, _ string) ([]byte, error) {
					if err := waitForDeploymentWitnessRead(ctx, projectionStarted); err != nil {
						return nil, err
					}
					close(witnessStarted)
					if tc.witnessFail {
						return nil, errors.New("witness unavailable")
					}
					return nil, waitForCancel(ctx)
				})}
			observer, err := NewApprovalObserver(cfg)
			if err != nil {
				t.Fatal(err)
			}
			got, err := observer.ObserveDelivery(ctx, f.query)
			wantCanceled := int32(1)
			var wantContextErr error
			if cancelRequest {
				wantCanceled, wantContextErr = 2, context.Canceled
			}
			if got != nil || !errors.Is(err, ErrApprovalUnavailable) || canceled.Load() != wantCanceled || ctx.Err() != wantContextErr {
				t.Fatalf("approved=%t, error=%v, canceled reads=%d, request context error=%v", got != nil, err, canceled.Load(), ctx.Err())
			}
		})
	}
}

func waitForDeploymentWitnessRead(ctx context.Context, started <-chan struct{}) error {
	select {
	case <-started:
		return nil
	case <-ctx.Done():
		return ctx.Err()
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

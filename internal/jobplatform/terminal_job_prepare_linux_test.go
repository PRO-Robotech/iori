// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobplatform

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/jobissuance"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

type terminalExecReaderFunc func(context.Context, kubeobserve.ManifestBirthKey) (kubeobserve.TerminalContainerExec, error)

func (f terminalExecReaderFunc) ReadTerminalContainerExec(ctx context.Context, key kubeobserve.ManifestBirthKey) (kubeobserve.TerminalContainerExec, error) {
	return f(ctx, key)
}

type terminalJobRuntimeFunc func(context.Context, kubeobserve.Pod, kubeobserve.UID) (kubeobserve.TerminalJobRuntimeObservation, error)

func (f terminalJobRuntimeFunc) Observe(ctx context.Context, pod kubeobserve.Pod, namespace kubeobserve.UID) (kubeobserve.TerminalJobRuntimeObservation, error) {
	return f(ctx, pod, namespace)
}

type issuanceConfirmerFunc func(context.Context, jobissuance.ReceiptLookup) (jobissuance.Receipt, error)

func (f issuanceConfirmerFunc) ConfirmReceipt(ctx context.Context, lookup jobissuance.ReceiptLookup) (jobissuance.Receipt, error) {
	return f(ctx, lookup)
}

func TestConfirmTerminalJobPrepareRequiresNodeAndOriginalPlan(t *testing.T) {
	const admissionUID = "9c15feb1-0e0f-407d-b145-843cb2130744"
	ticket, approved, _, platform := terminalApprovalFixture(t)
	profile, _, err := approved.DecodeDeliveryProfile()
	if err != nil {
		t.Fatal(err)
	}
	// The general plan fixture uses placeholders for these Kubernetes UIDs.
	ticket.Slot.NamespaceUID = "38cfbc0a-f137-4409-8c34-42032dfcf4ce"
	profile.NamespaceUID = ticket.Slot.NamespaceUID
	profile.ServiceAccountUID = "aea2f583-249d-4be7-bc45-c89bd3a6eca2"
	sealed, err := deploymentrender.NewSealedJobPodVerifier(platform)
	if err != nil {
		t.Fatal(err)
	}
	launch, err := sealed.Open(jobledger.ActiveRunQuery{Gate: approved.Selection.Gate, Key: ticket.Key, Slot: ticket.Slot,
		DefinitionDigest: ticket.DefinitionDigest, ChangeDigest: ticket.ChangeDigest}, profile, approved.Plan.PodTemplate,
		ticket.ImageDigest, approved.ManifestDigest)
	if err != nil {
		t.Fatal(err)
	}
	key := kubeobserve.ManifestBirthKey{
		Scope: kubeobserve.ManifestBirthScope{
			InstallationID: ticket.Scope.InstallationID, ClusterID: ticket.Slot.ClusterID,
		},
		NamespaceUID: kubeobserve.UID(ticket.Slot.NamespaceUID), PodUID: terminalPodUID,
		ContainerName: "app", ContainerID: strings.Repeat("a", 64), SandboxID: strings.Repeat("b", 64),
	}
	exitCode := int32(0)
	containerID := "containerd://" + key.ContainerID
	pod := kubeobserve.Pod{
		Name: "terminal-pod", UID: key.PodUID, Namespace: ticket.Slot.Namespace, ResourceVersion: "50", Phase: kubeobserve.PodSucceeded,
		ServiceAccountName: ticket.Scope.Address.ApplicationID, ContainerStatuses: []kubeobserve.ContainerStatus{
			{Name: "app", ContainerID: containerID, State: kubeobserve.ContainerTerminated,
				Termination: &kubeobserve.ContainerTermination{ContainerID: containerID, ExitCode: &exitCode}},
		},
	}
	createdAt := time.Now().UTC().Truncate(time.Millisecond).Add(-time.Minute)
	native := kubeobserve.TerminalJobRuntimeObservation{Key: key, PodResourceVersion: pod.ResourceVersion,
		RequestedImage: launch.DirectApproval().ApplicationImage, ConfigDigest: "sha256:" + strings.Repeat("9", 64),
		SandboxCreatedAt: createdAt.Add(-time.Second), SandboxAttempt: 2,
		ContainerCreatedAt: createdAt.Add(time.Millisecond), StartedAt: createdAt.Add(2 * time.Second), FinishedAt: createdAt.Add(3 * time.Second)}
	stopKey := kubeobserve.JobPodCgroupKey{Scope: key.Scope, NamespaceUID: key.NamespaceUID,
		JobUID: nativeTemplateJobUID, PodUID: key.PodUID, SandboxID: key.SandboxID}
	stopped := kubeobserve.JobPodCgroupStopSample{Key: stopKey, SandboxCreatedAt: native.SandboxCreatedAt,
		SandboxAttempt: native.SandboxAttempt, SampledAt: native.FinishedAt.Add(time.Second)}
	marker := workloaddelivery.PrepareMarker{
		Version: workloaddelivery.PrepareWireVersion, AttemptID: "9b0a56f1-63a4-4cb1-86f1-51dcbabbbcdd",
		ReceiptDigest: testManifest,
		Pod: workloaddelivery.PrepareQuery{PodName: pod.Name, PodUID: string(pod.UID), ProfileID: profile.ProfileID,
			LaunchPlanDigest: profile.LaunchPlanDigest, MaterialDigest: profile.DirectDelivery.MaterialDigest},
	}
	receipt := jobissuance.Receipt{Digest: marker.ReceiptDigest, RecordedAt: time.Now().UTC()}
	for _, test := range []struct {
		name            string
		alter           func(*TerminalJobLineage, *kubeobserve.TerminalContainerExec, *jobissuance.Receipt)
		alterRuntime    func(*kubeobserve.TerminalJobRuntimeObservation)
		alterStop       func(*kubeobserve.JobPodCgroupStopSample)
		stopUnavailable bool
		withoutStop     bool
		nativeAdmission bool
		wantRead        bool
	}{
		{name: "verified exact issuance", wantRead: true},
		{name: "native Prepare is keyed by the validating admission", nativeAdmission: true, wantRead: true},
		{name: "native admission cannot also claim a Metadata audit ID", nativeAdmission: true,
			alter: func(l *TerminalJobLineage, _ *kubeobserve.TerminalContainerExec, _ *jobissuance.Receipt) {
				l.Birth.AuditID = terminalAuditID
			}},
		{name: "native admission for another Pod", nativeAdmission: true,
			alter: func(l *TerminalJobLineage, _ *kubeobserve.TerminalContainerExec, _ *jobissuance.Receipt) {
				l.NativeAdmission.PodUID = nativeTemplateJobUID
			}},
		{name: "issuance profile without a stop reader", wantRead: true, withoutStop: true},
		{name: "no recorded stop", wantRead: true, stopUnavailable: true},
		{name: "stop journal belongs to another node incarnation", wantRead: true, alterStop: func(s *kubeobserve.JobPodCgroupStopSample) {
			s.Key.Scope.RuntimeIncarnation = "different-incarnation"
		}},
		{name: "stop journal belongs to another pod sandbox attempt", wantRead: true, alterStop: func(s *kubeobserve.JobPodCgroupStopSample) {
			s.SandboxAttempt++
		}},
		{name: "stop journal belongs to another sandbox lifetime", wantRead: true, alterStop: func(s *kubeobserve.JobPodCgroupStopSample) {
			s.SandboxCreatedAt = s.SandboxCreatedAt.Add(time.Second)
		}},
		{name: "empty cgroup sampled before this app finished", wantRead: true, alterStop: func(s *kubeobserve.JobPodCgroupStopSample) {
			s.SampledAt = native.FinishedAt.Add(-time.Nanosecond)
		}},
		{name: "receipt belongs to another attempt", alter: func(_ *TerminalJobLineage, _ *kubeobserve.TerminalContainerExec, r *jobissuance.Receipt) {
			r.Digest = "sha256:" + strings.Repeat("f", 64)
		}, wantRead: true},
		{name: "different native Job", alter: func(_ *TerminalJobLineage, p *kubeobserve.TerminalContainerExec, _ *jobissuance.Receipt) {
			p.JobUID = terminalPodUID
		}},
		{name: "different native Container", alter: func(_ *TerminalJobLineage, p *kubeobserve.TerminalContainerExec, _ *jobissuance.Receipt) {
			p.Birth.Key.ContainerID = strings.Repeat("b", 64)
		}},
		{name: "foreign prepared material", alter: func(_ *TerminalJobLineage, p *kubeobserve.TerminalContainerExec, _ *jobissuance.Receipt) {
			p.Prepare.Marker.Pod.MaterialDigest = "sha256:" + strings.Repeat("c", 64)
		}},
		{name: "container restarted", alter: func(l *TerminalJobLineage, _ *kubeobserve.TerminalContainerExec, _ *jobissuance.Receipt) {
			l.Birth.Pod.ContainerStatuses[0].RestartCount++
		}},
		{name: "same Pod different Kubernetes version", alterRuntime: func(r *kubeobserve.TerminalJobRuntimeObservation) {
			r.PodResourceVersion = "51"
		}},
		{name: "different sandbox", alterRuntime: func(r *kubeobserve.TerminalJobRuntimeObservation) {
			r.Key.SandboxID = strings.Repeat("c", 64)
		}},
		{name: "exit disagrees with retained Pod", alterRuntime: func(r *kubeobserve.TerminalJobRuntimeObservation) {
			r.ExitCode = 1
		}},
		{name: "runtime reused a different image config", alterRuntime: func(r *kubeobserve.TerminalJobRuntimeObservation) {
			r.ConfigDigest = "sha256:" + strings.Repeat("7", 64)
		}},
		{name: "runtime requested a different repository with the same digest", alterRuntime: func(r *kubeobserve.TerminalJobRuntimeObservation) {
			r.RequestedImage = "registry.example/team/another@" + launch.ManifestDigest
		}},
		{name: "CRI CREATE before container metadata", alterRuntime: func(r *kubeobserve.TerminalJobRuntimeObservation) {
			r.ContainerCreatedAt = createdAt.Add(-time.Nanosecond)
		}},
		{name: "CRI CREATE after Guard journal", alterRuntime: func(r *kubeobserve.TerminalJobRuntimeObservation) {
			r.ContainerCreatedAt = r.ContainerCreatedAt.Add(time.Second)
		}},
		{name: "CREATE witness recorded after container start", alter: func(_ *TerminalJobLineage, p *kubeobserve.TerminalContainerExec, _ *jobissuance.Receipt) {
			p.Birth.RecordedAt = native.StartedAt.Add(time.Nanosecond)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			lineage := TerminalJobLineage{
				Ticket: ticket, Job: kubeobserve.JobObservation{UID: nativeTemplateJobUID, Name: ticket.Slot.Name,
					Namespace: ticket.Slot.Namespace, NamespaceUID: key.NamespaceUID},
				Birth: kubeobserve.AdmittedPodProvenance{PodProvenance: kubeobserve.PodProvenance{
					Pod: pod, Controller: kubeobserve.OwnerReference{UID: nativeTemplateJobUID},
					NamespaceUID: key.NamespaceUID, ServiceAccountUID: kubeobserve.UID(profile.ServiceAccountUID),
				}, AuditID: terminalAuditID},
				Profile: profile, Launch: launch,
			}
			lineage.Birth.Pod.ContainerStatuses = append([]kubeobserve.ContainerStatus(nil), pod.ContainerStatuses...)
			wantAuthorizationID := terminalAuditID
			if test.nativeAdmission {
				lineage.Birth.AuditID = ""
				lineage.Birth.TemplateDigest = testManifest
				lineage.CreatorUID = "d4855fe8-3faa-4abd-8cf1-995eb8207af0"
				lineage.NativeAdmission = &jobledger.PodAttemptCandidate{PodUID: string(pod.UID), PodName: pod.Name,
					ShapeDigest: testManifest, AdmissionUID: admissionUID, CreatorName: kubeobserve.NativeJobPodCreator,
					CreatorUID: lineage.CreatorUID}
				wantAuthorizationID = admissionUID
			}
			proof := kubeobserve.TerminalContainerExec{
				JobUID: nativeTemplateJobUID, Birth: kubeobserve.ManifestBirth{Key: key, ManifestDigest: launch.ManifestDigest,
					ImageReference: native.RequestedImage, ConfigDigest: native.ConfigDigest, ContainerCreatedAt: createdAt,
					RecordedAt: createdAt.Add(time.Second)},
				Exec:    kubeobserve.ContainerExec{Key: key},
				Prepare: kubeobserve.ContainerPrepareObservation{Marker: marker},
			}
			returned := receipt
			if test.alter != nil {
				test.alter(&lineage, &proof, &returned)
			}
			observed := native
			if test.alterRuntime != nil {
				test.alterRuntime(&observed)
			}
			runtime := terminalJobRuntimeFunc(func(_ context.Context, selected kubeobserve.Pod, namespace kubeobserve.UID) (kubeobserve.TerminalJobRuntimeObservation, error) {
				if selected.UID != pod.UID || selected.ResourceVersion != pod.ResourceVersion || namespace != key.NamespaceUID {
					t.Fatal("did not independently observe the retained Pod and namespace")
				}
				return observed, nil
			})
			execs := terminalExecReaderFunc(func(_ context.Context, got kubeobserve.ManifestBirthKey) (kubeobserve.TerminalContainerExec, error) {
				if got != observed.Key {
					t.Fatal("did not read the guarded journal using the native attempt")
				}
				return proof, nil
			})
			receipts := issuanceConfirmerFunc(func(_ context.Context, q jobissuance.ReceiptLookup) (jobissuance.Receipt, error) {
				if !test.wantRead || q.Marker != marker || q.Pod != marker.Pod || q.AuditID != wantAuthorizationID ||
					q.Job.UID != nativeTemplateJobUID || q.Job.RunKey != ticket.Key.RunKey || q.Bindings == nil {
					t.Fatal("did not use the independently bound original issued attempt")
				}
				return returned, nil
			})
			var stopHistory TerminalJobStopHistory
			if !test.withoutStop {
				stopHistory = func(_ context.Context, requested kubeobserve.JobPodCgroupKey) (kubeobserve.JobPodCgroupStopSample, error) {
					if requested != stopKey || test.alter != nil || test.alterRuntime != nil {
						t.Fatalf("queried the Stop journal without a verified exact attempt: %+v", requested)
					}
					if test.stopUnavailable {
						return kubeobserve.JobPodCgroupStopSample{}, kubeobserve.ErrRuntimeUnavailable
					}
					sample := stopped
					if test.alterStop != nil {
						test.alterStop(&sample)
					}
					return sample, nil
				}
			}
			verifier, err := NewTerminalJobPrepareVerifier(runtime, execs, receipts, "site-a", stopHistory)
			if err != nil {
				t.Fatal(err)
			}
			got, err := verifier.Confirm(t.Context(), &lineage)
			if test.alter == nil && test.alterRuntime == nil && test.alterStop == nil && !test.stopUnavailable {
				if err != nil || got.Receipt != receipt || got.Runtime != native {
					t.Fatalf("exact node marker and approval did not confirm issuance: %+v, %v", got, err)
				}
				if test.withoutStop {
					if got.Stop != nil {
						t.Fatalf("returned Stop without a reader: %+v", got.Stop)
					}
				} else if got.Stop == nil || *got.Stop != stopped {
					t.Fatalf("lost the exact Stop sample: %+v", got.Stop)
				}
			} else if err != jobledger.ErrUnavailable || got != (TerminalJobPrepareConfirmation{}) {
				t.Fatalf("altered evidence confirmed issuance: %+v, %v", got, err)
			}
		})
	}
}

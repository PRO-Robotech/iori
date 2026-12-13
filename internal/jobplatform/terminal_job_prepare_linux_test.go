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

type issuanceConfirmerFunc func(context.Context, jobissuance.ReceiptLookup) (jobissuance.Receipt, error)

func (f issuanceConfirmerFunc) ConfirmReceipt(ctx context.Context, lookup jobissuance.ReceiptLookup) (jobissuance.Receipt, error) {
	return f(ctx, lookup)
}

func TestConfirmTerminalJobPrepareRequiresNodeAndOriginalPlan(t *testing.T) {
	ticket, approved, _, _ := terminalApprovalFixture(t)
	profile, _, err := approved.DecodeDeliveryProfile()
	if err != nil {
		t.Fatal(err)
	}
	// The general plan fixture uses placeholders for these Kubernetes UIDs.
	ticket.Slot.NamespaceUID = "38cfbc0a-f137-4409-8c34-42032dfcf4ce"
	profile.NamespaceUID = ticket.Slot.NamespaceUID
	profile.ServiceAccountUID = "aea2f583-249d-4be7-bc45-c89bd3a6eca2"
	key := kubeobserve.ManifestBirthKey{
		Scope: kubeobserve.ManifestBirthScope{
			InstallationID: ticket.Scope.InstallationID, ClusterID: ticket.Slot.ClusterID,
		},
		NamespaceUID: kubeobserve.UID(ticket.Slot.NamespaceUID), PodUID: terminalPodUID,
		ContainerName: "app", ContainerID: strings.Repeat("a", 64), SandboxID: strings.Repeat("b", 64),
	}
	pod := kubeobserve.Pod{
		Name: "terminal-pod", UID: key.PodUID, Namespace: ticket.Slot.Namespace, Phase: kubeobserve.PodSucceeded,
		ServiceAccountName: ticket.Scope.Address.ApplicationID, ContainerStatuses: []kubeobserve.ContainerStatus{
			{Name: "app", ContainerID: "containerd://" + key.ContainerID, State: kubeobserve.ContainerTerminated},
		},
	}
	marker := workloaddelivery.PrepareMarker{
		Version: workloaddelivery.PrepareWireVersion, AttemptID: "9b0a56f1-63a4-4cb1-86f1-51dcbabbbcdd",
		ReceiptDigest: testManifest,
		Pod: workloaddelivery.PrepareQuery{PodName: pod.Name, PodUID: string(pod.UID), ProfileID: profile.ProfileID,
			LaunchPlanDigest: profile.LaunchPlanDigest, MaterialDigest: profile.DirectDelivery.MaterialDigest},
	}
	receipt := jobissuance.Receipt{Digest: marker.ReceiptDigest, RecordedAt: time.Now().UTC()}
	for _, test := range []struct {
		name  string
		alter func(*TerminalJobLineage, *kubeobserve.TerminalContainerExec, *jobissuance.Receipt)
	}{
		{name: "verified exact issuance"},
		{name: "receipt belongs to another attempt", alter: func(_ *TerminalJobLineage, _ *kubeobserve.TerminalContainerExec, r *jobissuance.Receipt) {
			r.Digest = "sha256:" + strings.Repeat("b", 64)
		}},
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
	} {
		t.Run(test.name, func(t *testing.T) {
			lineage := TerminalJobLineage{
				Ticket: ticket, Job: kubeobserve.JobObservation{UID: nativeTemplateJobUID, Name: ticket.Slot.Name,
					Namespace: ticket.Slot.Namespace, NamespaceUID: key.NamespaceUID},
				Birth: kubeobserve.AdmittedPodProvenance{PodProvenance: kubeobserve.PodProvenance{
					Pod: pod, Controller: kubeobserve.OwnerReference{UID: nativeTemplateJobUID},
					NamespaceUID: key.NamespaceUID, ServiceAccountUID: kubeobserve.UID(profile.ServiceAccountUID),
				}, AuditID: terminalAuditID},
				Profile: profile, Launch: &deploymentrender.ApprovedJobLaunch{Plan: approved.Plan,
					ManifestDigest: approved.ManifestDigest, ChangeDigest: approved.ChangeDigest},
			}
			lineage.Birth.Pod.ContainerStatuses = append([]kubeobserve.ContainerStatus(nil), pod.ContainerStatuses...)
			proof := kubeobserve.TerminalContainerExec{
				JobUID: nativeTemplateJobUID, Birth: kubeobserve.ManifestBirth{Key: key, ManifestDigest: approved.ManifestDigest},
				Exec:    kubeobserve.ContainerExec{Key: key},
				Prepare: kubeobserve.ContainerPrepareObservation{Marker: marker},
			}
			returned := receipt
			if test.alter != nil {
				test.alter(&lineage, &proof, &returned)
			}
			execs := terminalExecReaderFunc(func(_ context.Context, got kubeobserve.ManifestBirthKey) (kubeobserve.TerminalContainerExec, error) {
				if got != key {
					t.Fatal("used a different physical app attempt")
				}
				return proof, nil
			})
			receipts := issuanceConfirmerFunc(func(_ context.Context, q jobissuance.ReceiptLookup) (jobissuance.Receipt, error) {
				if q.Marker != marker || q.Pod != marker.Pod || q.AuditID != terminalAuditID ||
					q.Job.UID != nativeTemplateJobUID || q.Job.RunKey != ticket.Key.RunKey || q.Bindings == nil {
					t.Fatal("did not use the independently bound original issued attempt")
				}
				return returned, nil
			})
			verifier, err := NewTerminalJobPrepareVerifier(execs, receipts, "site-a")
			if err != nil {
				t.Fatal(err)
			}
			got, err := verifier.Confirm(t.Context(), &lineage, key)
			if test.alter == nil {
				if err != nil || got != receipt {
					t.Fatalf("exact node marker and approval did not confirm issuance: %+v, %v", got, err)
				}
			} else if err != jobledger.ErrUnavailable || got != (jobissuance.Receipt{}) {
				t.Fatalf("altered evidence confirmed issuance: %+v, %v", got, err)
			}
		})
	}
}

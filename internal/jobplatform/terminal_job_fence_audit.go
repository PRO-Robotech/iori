// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobplatform

import (
	"context"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

// TerminalJobFenceAuditConfig identifies the pinned writer of the native
// sentinel and the validating webhook. Source reads the kube-apiserver
// Metadata audit trail for the same cluster as the retained Job reader.
type TerminalJobFenceAuditConfig struct {
	Writer, WriterUID, WebhookName, SentinelImage string
	Source                                        kubeobserve.JobFenceCreateAuditSource
}

type terminalJobFenceAudit struct {
	arbiter                    *kubeobserve.JobArbiter
	source                     kubeobserve.JobFenceCreateAuditSource
	writer, writerUID, webhook string
}

func newTerminalJobFenceAudit(kube kubeobserve.PodProvenanceConfig, cfg TerminalJobFenceAuditConfig) (*terminalJobFenceAudit, error) {
	if cfg.Source == nil || !nativeToken.MatchString(cfg.WriterUID) {
		return nil, jobledger.ErrInvalid
	}
	if _, err := kubeobserve.NewMetadataPodCreateSelector(cfg.WebhookName, kube.Namespace, cfg.Writer); err != nil {
		return nil, jobledger.ErrInvalid
	}
	arbiter, err := kubeobserve.NewJobArbiter(kubeobserve.JobArbiterConfig{
		Config: kube.Config, NamespaceUID: kube.NamespaceUID, SentinelImage: cfg.SentinelImage,
	})
	if err != nil {
		return nil, jobledger.ErrInvalid
	}
	return &terminalJobFenceAudit{arbiter: arbiter, source: cfg.Source, writer: cfg.Writer,
		writerUID: cfg.WriterUID, webhook: cfg.WebhookName}, nil
}

func (v *terminalJobFenceAudit) confirmRetainedRun(ctx context.Context, entry jobledger.Entry) (*kubeobserve.JobFenceCreateAuditEvidence, error) {
	if !entry.HasAuditableFenceDispatch() {
		return nil, jobledger.ErrUnavailable
	}
	ticket := entry.Ticket
	claim := kubeobserve.JobClaim{Name: ticket.Slot.Name, RunMarker: ticket.RunMarker, FenceMarker: ticket.FenceMarker}
	evidence, err := v.arbiter.ConfirmFenceCreateAudit(ctx, claim, kubeobserve.JobFenceCreateAuditQuery{
		AuditID: entry.FenceDispatch.AuditID, Writer: v.writer, WriterUID: v.writerUID, WebhookName: v.webhook,
		Retained: kubeobserve.JobObject{Kind: kubeobserve.JobKindRun, UID: kubeobserve.UID(entry.Object.UID)},
	}, v.source)
	if err != nil || (evidence.Result != kubeobserve.JobFenceCreateCollision && evidence.Result != kubeobserve.JobFenceCreateDeniedRetainedRun) {
		return nil, jobledger.ErrUnavailable
	}
	return &evidence, nil
}

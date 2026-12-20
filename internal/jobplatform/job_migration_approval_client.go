// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobplatform

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadplans"
)

const (
	NativeJobMigrationApprovalReadPath  = "/v1/read-native-job-migration-approval"
	NativeJobMigrationApprovalWritePath = "/v1/write-native-job-migration-approval"

	readNativeJobMigrationApproval  = "readNativeJobMigrationApproval"
	writeNativeJobMigrationApproval = "writeNativeJobMigrationApproval"
	installedJobPlanAPIURI          = "spiffe://iori-kind.local/ns/prt-iori/sa/iori-api-to-proxy"
	installedJobPlanProxyURI        = "spiffe://iori-kind.local/owners/iori-proxy"
	jobMigrationRequestWindow       = 3 * time.Second
	jobMigrationMaxRequestWindow    = 4 * time.Second
	jobMigrationExchangeLimit       = 32 << 10
)

// JobMigrationApprovalReader uses the enrolled controller client identity.
type JobMigrationApprovalReader struct{ transport *Client }

// JobMigrationApprovalWriter uses the enrolled API client identity.
type JobMigrationApprovalWriter struct{ transport *Client }

func NewJobMigrationApprovalReader(cfg ownerhttp.Config) (*JobMigrationApprovalReader, error) {
	transport, err := newJobMigrationApprovalClient(cfg, NativeJobMigrationApprovalReadPath, installedJobPlanControllerURI)
	if err != nil {
		return nil, err
	}
	return &JobMigrationApprovalReader{transport}, nil
}

func NewJobMigrationApprovalWriter(cfg ownerhttp.Config) (*JobMigrationApprovalWriter, error) {
	transport, err := newJobMigrationApprovalClient(cfg, NativeJobMigrationApprovalWritePath, installedJobPlanAPIURI)
	if err != nil {
		return nil, err
	}
	return &JobMigrationApprovalWriter{transport}, nil
}

func newJobMigrationApprovalClient(cfg ownerhttp.Config, path, clientURI string) (*Client, error) {
	if cfg.ClientCertificate.Leaf == nil && len(cfg.ClientCertificate.Certificate) != 0 {
		leaf, err := x509.ParseCertificate(cfg.ClientCertificate.Certificate[0])
		if err != nil {
			return nil, jobledger.ErrInvalid
		}
		cfg.ClientCertificate.Leaf = leaf
	}
	if (cfg.Path != "" && cfg.Path != path) || cfg.PeerURI != installedJobPlanProxyURI ||
		cfg.PeerSPKISHA256 == ([sha256.Size]byte{}) || !ownerhttp.MatchesPeerURI(cfg.ClientCertificate.Leaf, clientURI) ||
		cfg.Timeout < 0 || cfg.Timeout > jobMigrationRequestWindow {
		return nil, jobledger.ErrInvalid
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = jobMigrationRequestWindow
	}
	cfg.Path, cfg.RequestLimit, cfg.ResponseLimit = path, jobMigrationExchangeLimit, jobMigrationExchangeLimit
	return New(cfg, true)
}

func (c *JobMigrationApprovalReader) Close() {
	if c != nil {
		c.transport.Close()
	}
}

func (c *JobMigrationApprovalWriter) Close() {
	if c != nil {
		c.transport.Close()
	}
}

func (c *JobMigrationApprovalReader) ReadJobMigrationApproval(ctx context.Context,
	target workloadplans.JobMigrationApprovalTarget,
) (workloadplans.JobMigrationApprovalEvidence, error) {
	var empty workloadplans.JobMigrationApprovalEvidence
	if c == nil || c.transport == nil || ctx == nil || ctx.Err() != nil {
		return empty, jobledger.ErrUnavailable
	}
	input, deadline, err := makeJobMigrationApprovalInput(ctx, target)
	if err != nil {
		return empty, err
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	reply, err := c.transport.read(ctx, readNativeJobMigrationApproval, input, true)
	if err != nil {
		return empty, err
	}
	var data jobMigrationApprovalData
	if !decodeExactPlanInput(reply.Data, &data) || ctx.Err() != nil {
		return empty, jobledger.ErrUnavailable
	}
	evidence := data.evidence()
	if _, err := decodeJobMigrationApproval(target, evidence); err != nil {
		return empty, err
	}
	return evidence, nil
}

// ConfirmJobMigrationApproval returns the exact receipt committed by the owner.
// Repeating the same human decision must never extend its lifetime.
func (c *JobMigrationApprovalWriter) ConfirmJobMigrationApproval(ctx context.Context,
	target workloadplans.JobMigrationApprovalTarget, evidence workloadplans.JobMigrationApprovalEvidence,
) (workloadplans.JobMigrationApprovalEvidence, error) {
	var empty workloadplans.JobMigrationApprovalEvidence
	if c == nil || c.transport == nil || ctx == nil || ctx.Err() != nil {
		return empty, jobledger.ErrUnavailable
	}
	input, deadline, err := makeJobMigrationApprovalInput(ctx, target)
	if err != nil {
		return empty, err
	}
	approval, err := decodeJobMigrationApproval(target, evidence)
	if err != nil {
		return empty, err
	}
	deadline = minTime(deadline, approval.ExpiresAt)
	input.ExpiresAt = deadline.UTC().Format(time.RFC3339Nano)
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	reply, err := c.transport.read(ctx, writeNativeJobMigrationApproval,
		jobMigrationApprovalPut{Target: input, Evidence: wireJobMigrationApproval(evidence)}, true)
	if err != nil {
		return empty, err
	}
	var data jobMigrationApprovalData
	if !decodeExactPlanInput(reply.Data, &data) || ctx.Err() != nil {
		return empty, jobledger.ErrUnavailable
	}
	saved := data.evidence()
	if err := checkMigrationDecision(target, evidence, saved); err != nil {
		return empty, err
	}
	return saved, nil
}

// The signed timestamp and signature can differ when the first response was
// lost. The entire target and the person approving it must still match.
func checkMigrationDecision(target workloadplans.JobMigrationApprovalTarget, requested, saved workloadplans.JobMigrationApprovalEvidence) error {
	a, err := decodeJobMigrationApproval(target, requested)
	if err != nil {
		return err
	}
	b, err := decodeJobMigrationApproval(target, saved)
	if err != nil {
		return err
	}
	if a.SubjectID != b.SubjectID || a.DecisionID != b.DecisionID || a.Target != b.Target {
		return jobledger.ErrConflict
	}
	return nil
}

type jobMigrationApprovalInput struct {
	Gate             gateWire `json:"gate"`
	Key              keyWire  `json:"key"`
	DefinitionDigest string   `json:"definitionDigest"`
	ExpiresAt        string   `json:"expiresAt"`
}

type jobMigrationApprovalPut struct {
	Target   jobMigrationApprovalInput `json:"target"`
	Evidence jobMigrationApprovalData  `json:"evidence"`
}

type jobMigrationApprovalData struct {
	Selection workloaddelivery.JobMigrationSelection `json:"selection"`
	Receipt   json.RawMessage                        `json:"receipt"`
}

func wireJobMigrationApproval(e workloadplans.JobMigrationApprovalEvidence) jobMigrationApprovalData {
	return jobMigrationApprovalData{Selection: e.Selection, Receipt: e.Receipt}
}

func (e jobMigrationApprovalData) evidence() workloadplans.JobMigrationApprovalEvidence {
	return workloadplans.JobMigrationApprovalEvidence{Selection: e.Selection, Receipt: e.Receipt}
}

func (i jobMigrationApprovalInput) target() workloadplans.JobMigrationApprovalTarget {
	return workloadplans.JobMigrationApprovalTarget{Selection: workloadplans.JobPlanSelection{
		Gate: i.Gate.ledgerGate(), Key: i.Key.ledgerKey(),
	}, DefinitionDigest: i.DefinitionDigest}
}

func makeJobMigrationApprovalInput(ctx context.Context, target workloadplans.JobMigrationApprovalTarget,
) (jobMigrationApprovalInput, time.Time, error) {
	gate, key := target.Selection.Gate, target.Selection.Key
	if _, err := installedJobRunSelection(gate, key, target.DefinitionDigest); err != nil {
		return jobMigrationApprovalInput{}, time.Time{}, err
	}
	deadline := time.Now().Add(jobMigrationRequestWindow)
	if caller, ok := ctx.Deadline(); ok {
		deadline = minTime(deadline, caller)
	}
	return jobMigrationApprovalInput{Gate: wireGate(gate), Key: wireKey(key), DefinitionDigest: target.DefinitionDigest,
		ExpiresAt: deadline.UTC().Format(time.RFC3339Nano)}, deadline, nil
}

func decodeJobMigrationApproval(target workloadplans.JobMigrationApprovalTarget, evidence workloadplans.JobMigrationApprovalEvidence,
) (dbordereffect.CNPGMigrationApproval, error) {
	receipt, err := dbordereffect.DecodeCNPGMigrationApprovalReceipt(evidence.Selection, evidence.Receipt)
	approval := receipt.Approval
	job := approval.Target.Job
	now := time.Now()
	if err != nil || job.Gate != target.Selection.Gate || job.Key != target.Selection.Key ||
		job.DefinitionDigest != target.DefinitionDigest || now.Before(approval.IssuedAt) {
		return dbordereffect.CNPGMigrationApproval{}, jobledger.ErrDenied
	}
	if !now.Before(approval.ExpiresAt) {
		return dbordereffect.CNPGMigrationApproval{}, workloadplans.ErrJobMigrationApprovalExpired
	}
	return approval, nil
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

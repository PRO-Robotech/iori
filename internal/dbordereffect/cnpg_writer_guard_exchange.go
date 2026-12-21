// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/x509"
	"net/http"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const CNPGKindWriterGuardStatePath = "/internal/cnpg/writer-guard-state/v1"
const CNPGKindWriterGuardReaderURI = "spiffe://iori-kind.local/ns/prt-iori/sa/iori-controller-cnpg-audit-reader"

// CNPGGuardChallenge contains no operation, URI, credential or object. Both
// peers independently derive the three objects from installed settings.
type CNPGGuardChallenge struct {
	Nonces    []string  `json:"nonces"`
	ExpiresAt time.Time `json:"expiresAt"`
}

type CNPGGuardReceipt struct {
	Nonce      string    `json:"nonce"`
	AuditID    string    `json:"auditId"`
	HTTPStatus int       `json:"httpStatus"`
	StartedAt  time.Time `json:"startedAt"`
	FinishedAt time.Time `json:"finishedAt"`
	Response   []byte    `json:"response"`
}

// CNPGGuardWitness runs in the audit reader. Only one challenge per enrolled
// writer may be outstanding. Restart discards it without issuing a lease.
type CNPGGuardWitness struct {
	mu        sync.Mutex
	collector *CNPGWriterGuardCollector
	pending   *cnpgGuardCollection
}

func NewCNPGGuardWitness(cfg CNPGWriterGuardCollectorConfig) (*CNPGGuardWitness, error) {
	c, err := newCNPGWriterGuardCollector(cfg, true)
	if err != nil {
		return nil, err
	}
	return &CNPGGuardWitness{collector: c}, nil
}

func (w *CNPGGuardWitness) Begin(ctx context.Context) (CNPGGuardChallenge, error) {
	var empty CNPGGuardChallenge
	if w == nil || w.collector == nil || ctx == nil || ctx.Err() != nil || !w.mu.TryLock() {
		return empty, dborderowner.ErrUnavailable
	}
	defer w.mu.Unlock()
	if w.pending != nil && time.Now().Before(w.pending.deadline) {
		return empty, dborderowner.ErrUnavailable
	}
	w.pending = nil
	ctx, cancel := context.WithTimeout(ctx, w.collector.guard.cfg.Timeout)
	defer cancel()
	p, err := w.collector.beginCollection(ctx)
	if err != nil {
		return empty, err
	}
	if ctx.Err() != nil || !time.Now().Before(p.deadline) {
		return empty, dborderowner.ErrUnavailable
	}
	w.pending = p
	challenge := CNPGGuardChallenge{Nonces: make([]string, len(p.probes)), ExpiresAt: p.deadline.UTC().Truncate(time.Microsecond)}
	for i := range p.probes {
		challenge.Nonces[i] = p.probes[i].Nonce
	}
	return challenge, nil
}

func (w *CNPGGuardWitness) Finish(ctx context.Context, receipts []CNPGGuardReceipt) (CNPGSignedWriterGuardLease, error) {
	var empty CNPGSignedWriterGuardLease
	if w == nil || w.collector == nil || ctx == nil || ctx.Err() != nil || !w.mu.TryLock() {
		return empty, dborderowner.ErrUnavailable
	}
	defer w.mu.Unlock()
	p := w.pending
	// A failed transcript is terminal. A second try requires fresh nonces and a
	// new observation of the current webhook and the active fence.
	w.pending = nil
	now := time.Now().UTC()
	if p == nil || !now.Before(p.deadline) || len(receipts) != len(p.probes) {
		return empty, dborderowner.ErrDenied
	}
	last := p.begin
	for i, r := range receipts {
		probe := &p.probes[i]
		if r.Nonce != probe.Nonce || !jwsv1.ValidJTI(r.AuditID) || r.AuditID == r.Nonce ||
			r.HTTPStatus != http.StatusForbidden || r.StartedAt.Before(last) || r.FinishedAt.Before(r.StartedAt) || r.FinishedAt.After(now) ||
			len(r.Response) > maxReviewSize || !w.collector.guard.matchesProbeResponse(jsonObject(r.Response)) {
			return empty, dborderowner.ErrDenied
		}
		probe.AuditID, probe.HTTPStatus, probe.Response = r.AuditID, r.HTTPStatus, bytes.Clone(r.Response)
		probe.StartedAt, probe.FinishedAt = r.StartedAt.UTC(), r.FinishedAt.UTC()
		last = r.FinishedAt
	}
	ctx, cancel := context.WithDeadline(ctx, p.deadline)
	defer cancel()
	return w.collector.finishCollection(ctx, p)
}

// CNPGGuardProber has only the installed API route and local writer credential.
// There is no endpoint to perform a live CREATE or submit an arbitrary body.
type CNPGGuardProber struct {
	guard       CNPGWriterGuard
	profile     CNPGOrderPlanProfile
	client      *http.Client
	credentials CNPGCreateCredential
}

func NewCNPGGuardProber(cfg CNPGWriterGuardConfig, profile CNPGOrderPlanProfile, caFile string, roots *x509.CertPool, credentials CNPGCreateCredential) (*CNPGGuardProber, error) {
	if credentials == nil || !validCNPGWriterGuardEnrollment(cfg) || !ValidCNPGInstallationPlanSettings(profile) || caFile == "" {
		return nil, dborderowner.ErrInvalid
	}
	client, err := cnpgWriterGuardClient(cfg.APIServer, caFile, roots)
	if err != nil {
		return nil, err
	}
	return &CNPGGuardProber{guard: CNPGWriterGuard{cfg: cfg}, profile: profile, client: client, credentials: credentials}, nil
}

func (p *CNPGGuardProber) Probe(ctx context.Context, challenge CNPGGuardChallenge) ([]CNPGGuardReceipt, error) {
	if p == nil || p.client == nil || ctx == nil || ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	now := time.Now()
	if !now.Before(challenge.ExpiresAt) || challenge.ExpiresAt.After(now.Add(cnpgWriterGuardMaxExchange)) {
		return nil, dborderowner.ErrDenied
	}
	ctx, stop := context.WithDeadline(ctx, challenge.ExpiresAt)
	defer stop()
	probes, err := cnpgGuardDrafts(p.profile, p.guard.cfg.Namespace, challenge.Nonces)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, p.guard.cfg.Timeout)
	defer cancel()
	if err := p.guard.dispatch(ctx, p.client, p.credentials, &probes); err != nil {
		return nil, err
	}
	receipts := make([]CNPGGuardReceipt, len(probes))
	for i, probe := range probes {
		receipts[i] = CNPGGuardReceipt{Nonce: probe.Nonce, AuditID: probe.AuditID, HTTPStatus: probe.HTTPStatus,
			StartedAt: probe.StartedAt, FinishedAt: probe.FinishedAt, Response: probe.Response}
	}
	return receipts, nil
}

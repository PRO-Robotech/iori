// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"maps"
	"sync/atomic"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

const (
	cnpgPublicationPeriod = 15 * time.Second
	cnpgPublicationRetry  = 2 * time.Second
	cnpgPublicationBudget = 5 * time.Second
)

type cnpgPublicationRecords interface {
	OpenBao(context.Context) (string, string, error)
	Seal(context.Context, string, string, map[string]string) error
}

// The audit service is the sole reconciler of the two public Helm
// reservations. Readiness also requires a fresh observation of tenant PKI.
type cnpgKindPublication struct {
	records          cnpgPublicationRecords
	bootstrap        cnpgKindAuditBootstrap
	read             func() (dbordereffect.CNPGKindAuditStart, error)
	initial          dbordereffect.CNPGKindAuditStart
	pins             map[string]string
	server           string
	observeTenantPKI func(context.Context) bool

	epoch     atomic.Pointer[cnpgPublicationObservation]
	tenantPKI atomic.Pointer[cnpgPublicationObservation]
}

type cnpgPublicationObservation struct {
	validUntil time.Time
	stopped    <-chan struct{}
}

func newCNPGPublicationObservation(ctx context.Context, confirmed bool) *cnpgPublicationObservation {
	if !confirmed {
		return nil
	}
	return &cnpgPublicationObservation{
		validUntil: time.Now().Add(cnpgPublicationPeriod + cnpgPublicationBudget),
		stopped:    ctx.Done(),
	}
}

func (o *cnpgPublicationObservation) fresh() bool {
	if o == nil || !time.Now().Before(o.validUntil) {
		return false
	}
	select {
	case <-o.stopped:
		return false
	default:
		return true
	}
}

func newCNPGKindPublication(records cnpgPublicationRecords, bootstrap cnpgKindAuditBootstrap,
	read func() (dbordereffect.CNPGKindAuditStart, error), initial dbordereffect.CNPGKindAuditStart,
	pins map[string]string, server string, observeTenantPKI func(context.Context) bool,
) *cnpgKindPublication {
	return &cnpgKindPublication{records: records, bootstrap: bootstrap, read: read, initial: initial,
		pins: maps.Clone(pins), server: server, observeTenantPKI: observeTenantPKI}
}

func (a *cnpgAuditCutAuthority) publicationReady() bool {
	if a == nil {
		return false
	}
	if a.publication == nil {
		return a.kind == nil
	}
	return a.publication.epoch.Load().fresh()
}

func (p *cnpgKindPublication) reconcile(ctx context.Context) error {
	// The audit epoch cannot be rolled forward by a restart or by
	// encountering a conflicting reservation.
	current, err := p.read()
	if err != nil || current != p.initial || ctx.Err() != nil {
		return dborderowner.ErrUnavailable
	}
	approval, server, err := p.records.OpenBao(ctx)
	if err != nil || approval != p.pins["approval.ed25519"] || server != p.server || ctx.Err() != nil {
		return dborderowner.ErrDenied
	}
	body, err := json.Marshal(p.bootstrap.epochRecord(current))
	if err != nil {
		return err
	}
	// Seal compares immutable records, conditionally fills only empty
	// reservations, and confirms their UID and content after each write.
	if err := p.records.Seal(ctx, string(body), hex.EncodeToString(current.Source[:]), p.pins); err != nil {
		return err
	}
	return ctx.Err()
}

func (p *cnpgKindPublication) step(ctx context.Context) time.Duration {
	bounded, cancel := context.WithTimeout(ctx, cnpgPublicationBudget)
	defer cancel()
	// Publish the epoch before checking tenant PKI. Audit and RPCs can keep
	// using the confirmed epoch while tenant PKI is missing or unavailable.
	epochReady := p.reconcile(bounded) == nil && bounded.Err() == nil
	p.epoch.Store(newCNPGPublicationObservation(ctx, epochReady))
	tenantReady := bounded.Err() == nil && p.observeTenantPKI != nil &&
		p.observeTenantPKI(bounded) && bounded.Err() == nil
	p.tenantPKI.Store(newCNPGPublicationObservation(ctx, tenantReady))
	if !epochReady || !tenantReady {
		return cnpgPublicationRetry
	}
	return cnpgPublicationPeriod
}

func (p *cnpgKindPublication) run(ctx context.Context) error {
	defer p.epoch.Store(nil)
	defer p.tenantPKI.Store(nil)
	for ctx.Err() == nil {
		started := time.Now()
		delay := p.step(ctx)
		if delay == cnpgPublicationPeriod {
			// Include reconciliation time in the normal refresh cadence.
			delay -= time.Since(started)
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
	return nil
}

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
	OpenBao(context.Context) (string, string, string, error)
	Seal(context.Context, string, string, map[string]string) error
}

// The audit service is the sole reconciler of the two public Helm
// reservations. Its readiness and RPCs consume the last observation only.
type cnpgKindPublication struct {
	records          cnpgPublicationRecords
	bootstrap        cnpgKindAuditBootstrap
	read             func() (dbordereffect.CNPGKindAuditStart, error)
	initial          dbordereffect.CNPGKindAuditStart
	pins             map[string]string
	operator, server string
	validUntil       atomic.Pointer[time.Time]
}

func newCNPGKindPublication(records cnpgPublicationRecords, bootstrap cnpgKindAuditBootstrap,
	read func() (dbordereffect.CNPGKindAuditStart, error), initial dbordereffect.CNPGKindAuditStart,
	pins map[string]string, operator, server string,
) *cnpgKindPublication {
	return &cnpgKindPublication{records: records, bootstrap: bootstrap, read: read, initial: initial,
		pins: maps.Clone(pins), operator: operator, server: server}
}

func (a *cnpgAuditCutAuthority) publicationReady() bool {
	if a == nil {
		return false
	}
	if a.publication == nil {
		return a.kind == nil
	}
	until := a.publication.validUntil.Load()
	return until != nil && time.Now().Before(*until)
}

func (p *cnpgKindPublication) reconcile(ctx context.Context) error {
	// The audit epoch cannot be rolled forward by a restart or by
	// encountering a conflicting reservation.
	current, err := p.read()
	if err != nil || current != p.initial || ctx.Err() != nil {
		return dborderowner.ErrUnavailable
	}
	approval, operator, server, err := p.records.OpenBao(ctx)
	if err != nil || approval != p.pins["approval.ed25519"] || operator != p.operator || server != p.server || ctx.Err() != nil {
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
	if err := p.reconcile(bounded); err != nil || bounded.Err() != nil {
		p.validUntil.Store(nil)
		return cnpgPublicationRetry
	}
	until := time.Now().Add(cnpgPublicationPeriod + cnpgPublicationBudget)
	p.validUntil.Store(&until)
	return cnpgPublicationPeriod
}

func (p *cnpgKindPublication) run(ctx context.Context) error {
	defer p.validUntil.Store(nil)
	for ctx.Err() == nil {
		timer := time.NewTimer(p.step(ctx))
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
	return nil
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// CNPGWriterGuardFenceQuery challenges the installation authority for the
// active fence on one exact namespace, writer, API server and VWC revision.
type CNPGWriterGuardFenceQuery struct {
	Namespace   NamespaceTarget
	Writer      WriterIdentity
	APIServer   CNPGWriterGuardAPIServer
	Revision    CNPGWriterGuardRevision
	WebhookName string
	Challenge   string
}

// CNPGWriterGuardFenceInterval is immutable under the authority's active fence
// ID. The authority keeps the enrolled admission path in force through
// ValidUntil, including if the collector fails or stops reading its fence.
type CNPGWriterGuardFenceInterval struct {
	Mechanism   string
	ID          string
	ActiveSince time.Time
	ValidUntil  time.Time
}

type CNPGWriterGuardFenceObservation struct {
	Query      CNPGWriterGuardFenceQuery
	Interval   CNPGWriterGuardFenceInterval
	ObservedAt time.Time
}

// ReadCNPGWriterGuardFence belongs to the protected operator authority that
// serializes reconfiguration and can disable the writer, revoke CREATE access
// and drain live requests. Each call obtains a fresh challenged observation
// signed by that authority. An inactive or changed fence returns an error.
type ReadCNPGWriterGuardFence func(context.Context, CNPGWriterGuardFenceQuery) (CNPGWriterGuardFenceObservation, []byte, error)

// CNPGWriterGuardFenceProofBody gives the external operator the exact Ed25519
// message. Issue it only while the queried interval is active under physical
// installation controls. It has a separate domain from the collector artifact.
func CNPGWriterGuardFenceProofBody(observation CNPGWriterGuardFenceObservation) ([]byte, error) {
	query, interval := observation.Query, observation.Interval
	revision := query.Revision
	if !observedNamespaceValid(query.Namespace) || !principal.MatchString(query.Writer.Username) || !jwsv1.ValidJTI(query.Writer.UID) ||
		!query.APIServer.valid() || !objectName(revision.Name) || !jwsv1.ValidJTI(revision.UID) || revision.Generation <= 0 ||
		!jwsv1.ValidID(revision.ResourceVersion) || !workloaddelivery.ValidMaterialDigest(revision.Digest) ||
		!validCNPGWriterGuardWebhookName(query.WebhookName) || !jwsv1.ValidJTI(query.Challenge) ||
		interval.Mechanism != CNPGWriterGuardOperationalFence || !jwsv1.ValidJTI(interval.ID) || interval.ActiveSince.IsZero() ||
		observation.ObservedAt.Before(interval.ActiveSince) || !observation.ObservedAt.Before(interval.ValidUntil) {
		return nil, dborderowner.ErrInvalid
	}
	observation.Interval.ActiveSince, observation.Interval.ValidUntil = interval.ActiveSince.UTC(), interval.ValidUntil.UTC()
	observation.ObservedAt = observation.ObservedAt.UTC()
	raw, err := json.Marshal(observation)
	if err != nil || len(raw) > 16<<10 {
		return nil, dborderowner.ErrInvalid
	}
	return append([]byte("iori/database/cnpg/writer-guard-operator-fence-read/v1\x00"), raw...), nil
}

func (c *CNPGWriterGuardCollector) observeFence(ctx context.Context, revision CNPGWriterGuardRevision) (CNPGWriterGuardFenceObservation, error) {
	var empty CNPGWriterGuardFenceObservation
	challenge, err := uuid.NewRandom()
	if err != nil || ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	query := CNPGWriterGuardFenceQuery{Namespace: c.guard.cfg.Namespace, Writer: c.guard.cfg.Writer, APIServer: c.guard.cfg.APIServer,
		Revision: revision, WebhookName: c.guard.cfg.WebhookName, Challenge: challenge.String()}
	started := time.Now()
	observed, sig, err := c.readFence(ctx, query)
	finished := time.Now()
	if err != nil || ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	if observed.Query != query || len(sig) != ed25519.SignatureSize ||
		!freshMaterialRead(observed.ObservedAt, started.Add(-cnpgAuditClockSkew), finished.Add(cnpgAuditClockSkew)) ||
		observed.Interval.ActiveSince.After(finished) || !finished.Before(observed.Interval.ValidUntil.Add(-cnpgAuditClockSkew)) {
		return empty, dborderowner.ErrDenied
	}
	message, err := CNPGWriterGuardFenceProofBody(observed)
	if err != nil || !ed25519.Verify(c.fenceKey, message, sig) {
		return empty, dborderowner.ErrDenied
	}
	observed.Interval.ActiveSince, observed.Interval.ValidUntil = observed.Interval.ActiveSince.UTC(), observed.Interval.ValidUntil.UTC()
	return observed, nil
}

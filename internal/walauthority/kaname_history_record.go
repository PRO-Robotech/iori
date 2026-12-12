// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"context"
	"encoding/json"
	"regexp"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"
)

const kanameHistoryKind = "kaname-registration-history"

var (
	kanameHistoryCheckpoint = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	kanameHistoryLSN        = regexp.MustCompile(`^[0-9A-F]{1,8}/[0-9A-F]{1,8}$`)
)

type kanameHistoryPrimary struct {
	SystemIdentifier  string    `json:"systemIdentifier"`
	DatabaseOID       uint32    `json:"databaseOid"`
	BootstrapTimeline string    `json:"bootstrapTimeline"`
	BootstrappedAt    time.Time `json:"bootstrappedAt"`
	Timeline          string    `json:"timeline"`
	StartedAt         time.Time `json:"startedAt"`
}

func (p *kanameHistoryPrimary) UnmarshalJSON(raw []byte) error {
	type fields kanameHistoryPrimary
	return decodeObject(raw, (*fields)(p), "systemIdentifier", "databaseOid", "bootstrapTimeline", "bootstrappedAt", "timeline", "startedAt")
}

func (p kanameHistoryPrimary) valid() bool {
	return decimalID(p.SystemIdentifier) != 0 && p.DatabaseOID != 0 &&
		walTimeline.MatchString(p.BootstrapTimeline) && p.BootstrapTimeline != "00000000" &&
		walTimeline.MatchString(p.Timeline) && p.Timeline != "00000000" &&
		!p.BootstrappedAt.IsZero() && p.BootstrappedAt.Location() == time.UTC &&
		!p.StartedAt.IsZero() && p.StartedAt.Location() == time.UTC
}

type kanameHistoryRecord struct {
	Version          int                   `json:"version"`
	Kind             string                `json:"kind"`
	InstallationID   string                `json:"installationId"`
	Active           bool                  `json:"active"`
	Generation       string                `json:"generation"`
	Primary          *kanameHistoryPrimary `json:"primary,omitempty"`
	CheckpointDigest string                `json:"checkpointDigest,omitempty"`
	MinimumFlushLSN  string                `json:"minimumFlushLsn,omitempty"`
}

type kanameHistoryFence struct {
	Active           bool                 `json:"active"`
	Generation       string               `json:"generation"`
	Revision         string               `json:"revision"`
	Primary          kanameHistoryPrimary `json:"primary"`
	CheckpointDigest string               `json:"checkpointDigest"`
	MinimumFlushLSN  string               `json:"minimumFlushLsn"`
}

func decodeKanameHistoryRecord(raw []byte, installationID string) (kanameHistoryFence, bool) {
	var envelope struct {
		Active bool `json:"active"`
	}
	if len(raw) > maxEtcdRecordBytes || !utf8.Valid(raw) || json.Unmarshal(raw, &envelope) != nil {
		return kanameHistoryFence{}, false
	}
	keys := []string{"version", "kind", "installationId", "active", "generation"}
	if envelope.Active {
		keys = append(keys, "primary", "checkpointDigest", "minimumFlushLsn")
	}
	var record kanameHistoryRecord
	if decodeObject(raw, &record, keys...) != nil || record.Version != 1 ||
		record.Kind != kanameHistoryKind || record.InstallationID != installationID {
		return kanameHistoryFence{}, false
	}
	fence := kanameHistoryFence{Active: record.Active, Generation: record.Generation}
	if !record.Active {
		return fence, decimalID(record.Generation) != 0 || record.Generation == "0"
	}
	if decimalID(record.Generation) == 0 || !record.Primary.valid() ||
		!kanameHistoryCheckpoint.MatchString(record.CheckpointDigest) ||
		!kanameHistoryLSN.MatchString(record.MinimumFlushLSN) || parseLSN(record.MinimumFlushLSN) == 0 {
		return kanameHistoryFence{}, false
	}
	fence.Primary = *record.Primary
	fence.CheckpointDigest = record.CheckpointDigest
	fence.MinimumFlushLSN = record.MinimumFlushLSN
	return fence, true
}

// EtcdKanameHistoryReader reads a separate, persistent enrollment record at
// the current etcd quorum. It owns read-only connections and no PostgreSQL handle.
type EtcdKanameHistoryReader struct {
	*etcdExactReader
	mu         sync.Mutex
	revision   uint64
	generation uint64
	latest     kanameHistoryFence
}

// NewEtcdKanameHistoryReader requires a client identity authorized only to
// read the exact installation key. Its reader cannot publish admissions.
func NewEtcdKanameHistoryReader(config EtcdConfig) (*EtcdKanameHistoryReader, error) {
	reader, err := newEtcdExactReader(config)
	if err != nil {
		return nil, err
	}
	return &EtcdKanameHistoryReader{etcdExactReader: reader}, nil
}

func (r *EtcdKanameHistoryReader) current(ctx context.Context, installationID string) (kanameHistoryFence, error) {
	var fence kanameHistoryFence
	var mod uint64
	err := r.readRecord(ctx, installationID, func(value []byte, revision int64) bool {
		var valid bool
		fence, valid = decodeKanameHistoryRecord(value, installationID)
		mod = uint64(revision)
		fence.Revision = strconv.FormatInt(revision, 10)
		return valid
	})
	if err != nil {
		return kanameHistoryFence{}, err
	}
	if !r.observe(ctx, fence, mod) {
		return kanameHistoryFence{}, errUnavailable
	}
	return fence, nil
}

// Only the current read authorizes a proof. Retained state can veto generation
// regression, reuse after closure and WAL floor regression within a generation.
func (r *EtcdKanameHistoryReader) observe(ctx context.Context, fence kanameHistoryFence, revision uint64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if verificationExpired(ctx) || revision < r.revision {
		return false
	}
	if revision == r.revision {
		return r.latest == fence && fence.Active
	}
	generation := decimalID(fence.Generation)
	continuing := generation == r.generation && r.latest.Active && fence.Primary == r.latest.Primary &&
		parseLSN(fence.MinimumFlushLSN) >= parseLSN(r.latest.MinimumFlushLSN)
	r.revision = revision
	if !fence.Active || (!continuing && generation <= r.generation) {
		r.latest = kanameHistoryFence{}
		r.generation = max(r.generation, generation)
		return false
	}
	r.latest, r.generation = fence, generation
	return true
}

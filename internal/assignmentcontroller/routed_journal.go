// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

const routedJournalVersion = 1

type routedPhase int

const (
	enableRoutedSlots routedPhase = iota + 1
	reserveRoutedSlot
	executeRoutedWorkload
	settleRoutedSlot
	sampleRoutedSlot
	readyRoutedPool
	attemptedRoutedPool
	publishedRoutedPool
)

type routedIntent struct {
	Version     int    `json:"version"`
	Binding     string `json:"binding"`
	Pair        pair   `json:"pair"`
	Fingerprint string `json:"fingerprint"`
	Replicas    int32  `json:"replicas"`
}

type routedEntry struct {
	Intent       routedIntent          `json:"intent"`
	Phase        routedPhase           `json:"phase"`
	ChangeDigest string                `json:"changeDigest,omitempty"`
	Pool         *routedPool           `json:"pool,omitempty"`
	LastExpired  *expiredRoutedAttempt `json:"lastExpired,omitempty"`
}

type routedSelection struct {
	ExpectedEdge int64    `json:"expectedEdgeVersion"`
	SnapshotID   string   `json:"snapshotId"`
	ObservedAt   string   `json:"observedAt"`
	InstanceIDs  []string `json:"instanceIds"`
}

type routedPool struct {
	routedSelection
	CommandID string `json:"commandId"`
}

type expiredRoutedAttempt struct {
	CommandID   string `json:"commandId"`
	ObservedAt  string `json:"observedAt"`
	ConfirmedAt string `json:"expiredUnappliedAt"`
}

func (r expiredRoutedAttempt) valid() bool {
	observed, observedOK := parseOwnerTime(r.ObservedAt)
	confirmed, confirmedOK := parseOwnerTime(r.ConfirmedAt)
	return jwsv1.ValidID(r.CommandID) && observedOK && confirmedOK && !confirmed.Before(observed.Add(routeledger.PoolObservationLifetime))
}

func (r expiredRoutedAttempt) allows(pool routedPool) bool {
	return pool.CommandID != r.CommandID && pool.ObservedAt > r.ObservedAt
}

func (e routedEntry) workloadCommandID() string {
	encoded, _ := json.Marshal(struct {
		Intent       routedIntent
		ChangeDigest string
	}{e.Intent, e.ChangeDigest})
	return fmt.Sprintf("iori-routed-workload-%x", sha256.Sum256(encoded))
}

func (e routedEntry) poolCommandID(selection routedSelection) string {
	encoded, _ := json.Marshal(struct {
		Workload  string
		Selection routedSelection
	}{e.workloadCommandID(), selection})
	return fmt.Sprintf("iori-routed-pool-%x", sha256.Sum256(encoded))
}

func (e routedEntry) valid() bool {
	i := e.Intent
	if i.Version != routedJournalVersion || !digestPattern.MatchString(i.Binding) || !i.Pair.valid() || i.Pair.Revision <= 0 ||
		!digestPattern.MatchString(i.Fingerprint) || i.Replicas <= 0 || i.Replicas > routeledger.MaxPoolInstances ||
		e.Phase < enableRoutedSlots || e.Phase > publishedRoutedPool {
		return false
	}
	if e.LastExpired != nil && (e.Phase < sampleRoutedSlot || !e.LastExpired.valid()) {
		return false
	}
	if e.Phase == enableRoutedSlots {
		return e.ChangeDigest == "" && e.Pool == nil
	}
	if !digestPattern.MatchString(e.ChangeDigest) {
		return false
	}
	if e.Phase < readyRoutedPool {
		return e.Pool == nil
	}
	return e.Pool != nil && e.Pool.routedSelection.valid(i.Replicas) && e.Pool.CommandID == e.poolCommandID(e.Pool.routedSelection) &&
		(e.LastExpired == nil || e.LastExpired.allows(*e.Pool))
}

func (s routedSelection) valid(replicas int32) bool {
	return s.ExpectedEdge == initialEdgeVersion && s.validObservation(replicas)
}

func (s routedSelection) validObservation(replicas int32) bool {
	at, ok := parseOwnerTime(s.ObservedAt)
	if !ok || at.Nanosecond()%int(time.Millisecond) != 0 ||
		!jwsv1.ValidID(s.SnapshotID) || len(s.InstanceIDs) != int(replicas) {
		return false
	}
	for i, id := range s.InstanceIDs {
		if !jwsv1.ValidID(id) || (i > 0 && s.InstanceIDs[i-1] >= id) {
			return false
		}
	}
	return true
}

func (s routedSelection) fresh(now time.Time) bool {
	at, ok := parseOwnerTime(s.ObservedAt)
	return ok && !at.After(now) && now.Before(at.Add(routeledger.PoolObservationLifetime))
}

func (s routedSelection) expired(now time.Time) bool {
	at, ok := parseOwnerTime(s.ObservedAt)
	return ok && !now.Before(at.Add(routeledger.PoolObservationLifetime))
}

func (j *Journal) routedPath(b installedRoutedBootstrap) string {
	return filepath.Join(j.directory, b.scope.Address.EnvironmentID+"-routed-bootstrap.json")
}

func (j *Journal) loadRouted(b installedRoutedBootstrap, intent routedIntent) (*routedEntry, error) {
	entry, err := j.readRouted(b)
	if err != nil || entry == nil {
		return entry, err
	}
	if entry.Intent != intent {
		return nil, errRecoveryRequired
	}
	return entry, nil
}

func (j *Journal) readRouted(b installedRoutedBootstrap) (*routedEntry, error) {
	path := j.routedPath(b)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, errJournal
	}
	raw, err := trustedfile.Read(path, maxJournalBytes, true)
	if err != nil {
		return nil, errJournal
	}
	var entry routedEntry
	if json.Unmarshal(raw, &entry) != nil || !entry.valid() || entry.Intent.Binding != b.binding {
		return nil, errRecoveryRequired
	}
	encoded, err := json.Marshal(&entry)
	if err != nil || !bytes.Equal(raw, encoded) {
		return nil, errRecoveryRequired
	}
	if err := j.syncDirectory(); err != nil {
		return nil, err
	}
	return &entry, nil
}

func (j *Journal) saveRouted(b installedRoutedBootstrap, entry *routedEntry) error {
	if !entry.valid() || entry.Intent.Binding != b.binding {
		return errRecoveryRequired
	}
	encoded, err := json.Marshal(entry)
	if err != nil || len(encoded) > maxJournalBytes || trustedfile.WritePrivate(j.routedPath(b), encoded) != nil {
		return errJournal
	}
	return nil
}

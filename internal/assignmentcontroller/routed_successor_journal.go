// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

type routedSuccessorPhase int

const (
	reserveSuccessor routedSuccessorPhase = iota + 1
	executeSuccessor
	settleSuccessor
	settledSuccessor
	attemptedSuccessorPool
	publishedSuccessorPool
	historicalSuccessorPool
)

// Keep the accepting publication attached to the inactive-slot intent.
// A drain-only edge advance can change the version without changing this pool.
type routedServingPool struct {
	TargetID  string         `json:"targetId"`
	CommandID string         `json:"commandId"`
	Edge      int64          `json:"edgeVersion,string"`
	Epoch     int64          `json:"epoch,string"`
	Edit      routedSlotEdit `json:"edit"`
}

type routedSuccessorIntent struct {
	routedIntent
	Serving       routedServingPool `json:"serving"`
	TargetID      string            `json:"targetId"`
	PreviousEpoch int64             `json:"previousEpoch,string"`
	ChangeDigest  string            `json:"changeDigest"`
}

type routedSuccessorEntry struct {
	Intent          routedSuccessorIntent      `json:"intent"`
	Phase           routedSuccessorPhase       `json:"phase"`
	Result          routeledger.SlotEditResult `json:"result,omitempty"`
	Pool            *routedPool                `json:"pool,omitempty"`
	LastExpired     *expiredRoutedAttempt      `json:"lastExpired,omitempty"`
	PriorResolution *routedPriorPoolWitness    `json:"priorResolution,omitempty"`
}

type routedPriorPoolWitness struct {
	CurrentPair pair                 `json:"currentPair"`
	Resolution  routedPoolResolution `json:"resolution"`
}

func (w routedPriorPoolWitness) valid(b installedRoutedBootstrap, prior pair, pool routedPool) bool {
	if !w.CurrentPair.valid() || !w.CurrentPair.advances(prior) {
		return false
	}
	r := w.Resolution
	intent, err := b.poolIntentDigest(prior, pool)
	if err != nil || r.CommandID != pool.CommandID || r.IntentDigest != intent {
		return false
	}
	switch r.State {
	case routeledger.PoolApplied:
		return r.EdgeVersion == pool.ExpectedEdge+1 && r.ExpiredAt == ""
	case routeledger.PoolExpiredUnapplied:
		expired := expiredRoutedAttempt{CommandID: r.CommandID, ObservedAt: pool.ObservedAt, ConfirmedAt: r.ExpiredAt}
		return r.EdgeVersion == 0 && expired.valid()
	case routeledger.PoolFencedUnapplied:
		return r.EdgeVersion == 0 && r.ExpiredAt == ""
	default:
		return false
	}
}

func (i routedSuccessorIntent) edit(controller string) routedSlotEdit {
	body, _ := json.Marshal(i)
	return routedSlotEdit{Pair: i.Pair, ControllerID: controller, ChangeDigest: i.ChangeDigest,
		CommandID: fmt.Sprintf("iori-routed-successor-%x", sha256.Sum256(body))}
}

func (i routedSuccessorIntent) poolCommandID(selection routedSelection) string {
	body, _ := json.Marshal(struct {
		Intent    routedSuccessorIntent
		Selection routedSelection
	}{i, selection})
	return fmt.Sprintf("iori-routed-successor-pool-%x", sha256.Sum256(body))
}

func (e routedSuccessorEntry) valid(b installedRoutedBootstrap) bool {
	i := e.Intent
	pool := i.Serving
	candidate := b.slotIndex(i.TargetID)
	if b.Successor == nil || i.Version != routedJournalVersion || i.Binding != b.successorBinding ||
		candidate < 0 || b.Slots[1-candidate].TargetID != pool.TargetID ||
		!i.Pair.valid() || i.Pair.Revision <= 0 || !digestPattern.MatchString(i.Fingerprint) ||
		i.Replicas < 1 || i.Replicas > routeledger.MaxPoolInstances ||
		!jwsv1.ValidID(pool.CommandID) || pool.Edge <= initialEdgeVersion || pool.Epoch < 1 ||
		!i.Pair.advances(pool.Edit.Pair) || !pool.Edit.Pair.valid() || pool.Edit.Pair.Revision <= 0 ||
		(pool.Edit.Pair.Generation == i.Pair.Generation && pool.Edit.ControllerID != b.route.ControllerID) ||
		!jwsv1.ValidID(pool.Edit.ControllerID) || !jwsv1.ValidID(pool.Edit.CommandID) ||
		!digestPattern.MatchString(pool.Edit.ChangeDigest) ||
		i.PreviousEpoch < 0 || i.PreviousEpoch == math.MaxInt64 || !digestPattern.MatchString(i.ChangeDigest) {
		return false
	}
	if e.LastExpired != nil && (e.Phase < settledSuccessor || e.Result != routeledger.SlotApplied || !e.LastExpired.valid()) {
		return false
	}
	if (e.Phase == historicalSuccessorPool) != (e.PriorResolution != nil) {
		return false
	}
	switch e.Phase {
	case reserveSuccessor, executeSuccessor:
		return e.Result == "" && e.Pool == nil
	case settleSuccessor, settledSuccessor:
		return e.Pool == nil && (e.Result == routeledger.SlotApplied || e.Result == routeledger.SlotStopped)
	case attemptedSuccessorPool, publishedSuccessorPool, historicalSuccessorPool:
		return e.Result == routeledger.SlotApplied && e.Pool != nil && e.Pool.ExpectedEdge >= pool.Edge &&
			e.Pool.ExpectedEdge < math.MaxInt64 && e.Pool.validObservation(i.Replicas) &&
			e.Pool.CommandID == i.poolCommandID(e.Pool.routedSelection) && (e.LastExpired == nil || e.LastExpired.allows(*e.Pool)) &&
			(e.PriorResolution == nil || e.PriorResolution.valid(b, i.Pair, *e.Pool))
	default:
		return false
	}
}

func (j *Journal) successorPath(b installedRoutedBootstrap) string {
	return filepath.Join(j.directory, b.scope.Address.EnvironmentID+"-routed-successor.json")
}

func (j *Journal) loadRoutedSuccessor(b installedRoutedBootstrap) (*routedSuccessorEntry, error) {
	path := j.successorPath(b)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, errJournal
	}
	raw, err := trustedfile.Read(path, maxJournalBytes, true)
	if err != nil {
		return nil, errJournal
	}
	var entry routedSuccessorEntry
	if json.Unmarshal(raw, &entry) != nil || !entry.valid(b) {
		return nil, errRecoveryRequired
	}
	encoded, err := json.Marshal(entry)
	if err != nil || !bytes.Equal(raw, encoded) {
		return nil, errRecoveryRequired
	}
	if err := j.syncDirectory(); err != nil {
		return nil, err
	}
	return &entry, nil
}

func (j *Journal) saveRoutedSuccessor(b installedRoutedBootstrap, entry *routedSuccessorEntry) error {
	if !entry.valid(b) {
		return errRecoveryRequired
	}
	raw, err := json.Marshal(entry)
	if err != nil || len(raw) > maxJournalBytes || trustedfile.WritePrivate(j.successorPath(b), raw) != nil {
		return errJournal
	}
	return nil
}

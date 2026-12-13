// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeledger

import (
	"cmp"
	"context"
	"errors"
	"math"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/store"
)

// DeploymentSlot is an installed physical writer in the protected inventory.
// Neither a Pod label nor a logical workload target is a Deployment identity.
type DeploymentSlot struct {
	TargetID, ClusterID, NamespaceUID, DeploymentUID string
}

type SlotChange struct {
	TargetID, CommandID, ChangeDigest string
	PreviousEpoch                     int64
}

// SlotEdit is a durable reservation. The Deployment owner still guards and
// deduplicates the exact write through its own fenced command journal.
type SlotEdit struct {
	Slot   DeploymentSlot
	Fence  Fence
	Change SlotChange
	Epoch  int64
}

type SlotEditResult string

const (
	SlotApplied     SlotEditResult = "applied"
	SlotDeactivated SlotEditResult = "deactivated"
	SlotStopped     SlotEditResult = "stopped"
)

// Valid reports whether a workload owner can return this terminal outcome.
func (r SlotEditResult) Valid() bool {
	return r == SlotApplied || r == SlotDeactivated || r == SlotStopped
}

// This database-wide lock serializes rollout enrollment against publication by
// any route in the same ledger. The pool trigger takes the same shared lock.
const rolloutEnrollmentLock int64 = 20261205170001

// SlotSettlementAuthority reads the authoritative terminal outcome for the
// exact Deployment command and proves that it can no longer perform a write.
// When the command was never issued, a stopped result requires both an
// authoritative absence and a durable successor fence that bars its issuance.
// Absence alone, timeout and caller assertions cannot settle an edit.
// It is called outside the route row lock to avoid locking both owners at once.
type SlotSettlementAuthority interface {
	ConfirmSlotSettlement(context.Context, Scope, SlotEdit) (SlotEditResult, error)
}

type SlotProgress struct {
	DeploymentSlot
	Epoch     int64
	Edit      *SlotEdit
	Result    SlotEditResult
	SettledAt *time.Time
}

type RolloutSlotProgress struct {
	SlotProgress
	Accepting bool
	InFlight  int64
}

type RolloutProgress struct {
	FenceState
	PoolCommandID string
	Slots         []RolloutSlotProgress
}

// EnableRolloutSlots opts a virgin route into a fixed two-slot layout. Old
// publications do not carry trusted slot provenance and cannot be adopted.
func (o *FenceOwner) EnableRolloutSlots(ctx context.Context, fence Fence) error {
	return o.enableRolloutSlots(ctx, fence, nil, nil)
}

// EnableRolloutSlotsChecked verifies the caller's exact installation and
// physical pins under the open route fence before registering the layout.
func (o *FenceOwner) EnableRolloutSlotsChecked(ctx context.Context, fence Fence, expectedScope Scope, expectedSlots []DeploymentSlot) error {
	slots, valid := canonicalRolloutSlots(expectedSlots)
	if !expectedScope.Valid() || !valid || !slices.Equal(slots, expectedSlots) {
		return ErrInvalid
	}
	return o.enableRolloutSlots(ctx, fence, &expectedScope, slots)
}

func (o *FenceOwner) enableRolloutSlots(ctx context.Context, fence Fence, expectedScope *Scope, expectedSlots []DeploymentSlot) error {
	_, err := withOpenFence(ctx, o, fence, func(tx pgx.Tx, key routeKey, state routeState, inventory []store.FenceTarget) (struct{}, error) {
		if expectedScope != nil && (*expectedScope != o.config.Scope || !slices.Equal(expectedSlots, o.config.RolloutSlots)) {
			return struct{}{}, ErrConflict
		}
		if !o.hasRolloutInventory(inventory) {
			return struct{}{}, ErrStale
		}
		slots, err := readRolloutSlots(ctx, tx, key)
		if err != nil {
			return struct{}{}, err
		}
		if len(slots) != 0 {
			if o.matchesRollout(slots) {
				return struct{}{}, nil
			}
			return struct{}{}, ErrConflict
		}
		if state.EdgeVersion != 1 || len(state.pool) != 0 || state.RemovedAtRevision != 0 {
			return struct{}{}, ErrConflict
		}
		if _, err := tx.Exec(ctx, `SELECT pg_catalog.pg_advisory_xact_lock($1)`, rolloutEnrollmentLock); err != nil {
			return struct{}{}, err
		}
		const hasHistory = `SELECT EXISTS (SELECT FROM ONLY iori_route.commands WHERE scope_key = $1)
			OR EXISTS (SELECT FROM ONLY iori_route.requests WHERE scope_key = $1)`
		var history bool
		if err := tx.QueryRow(ctx, hasHistory, key.id).Scan(&history); err != nil {
			return struct{}{}, err
		}
		if history {
			return struct{}{}, ErrConflict
		}
		const hasLegacyTraffic = `SELECT EXISTS (
			SELECT FROM ONLY iori_route.routes AS route WHERE route.pool <> '[]'::jsonb
				AND NOT EXISTS (SELECT FROM ONLY iori_route.rollout_slots AS slot WHERE slot.scope_key = route.scope_key)
		) OR EXISTS (
			SELECT FROM ONLY iori_route.requests AS request WHERE NOT request.completed
				AND NOT EXISTS (SELECT FROM ONLY iori_route.rollout_slots AS slot WHERE slot.scope_key = request.scope_key)
		)`
		var legacyTraffic bool
		if err := tx.QueryRow(ctx, hasLegacyTraffic).Scan(&legacyTraffic); err != nil {
			return struct{}{}, err
		}
		if legacyTraffic {
			return struct{}{}, ErrConflict
		}
		const register = `INSERT INTO iori_route.rollout_slots
			(scope_key, position, target_id, cluster_id, namespace_uid, deployment_uid)
			VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING`
		for i, slot := range o.config.RolloutSlots {
			written, err := tx.Exec(ctx, register, key.id, int16(i+1), slot.TargetID, slot.ClusterID, slot.NamespaceUID, slot.DeploymentUID)
			if err != nil {
				return struct{}{}, err
			}
			if written.RowsAffected() != 1 {
				return struct{}{}, ErrConflict
			}
		}
		return struct{}{}, nil
	})
	return err
}

// ReserveSlotEdit invalidates qualification before a Deployment owner may
// issue its physical CAS. Reserve and publish serialize on the same route row.
func (o *FenceOwner) ReserveSlotEdit(ctx context.Context, fence Fence, change SlotChange) (SlotEdit, error) {
	if !change.valid() {
		return SlotEdit{}, ErrInvalid
	}
	return withOpenFence(ctx, o, fence, func(tx pgx.Tx, key routeKey, state routeState, inventory []store.FenceTarget) (SlotEdit, error) {
		if fence.Revision < 1 || !o.hasRolloutInventory(inventory) {
			return SlotEdit{}, ErrStale
		}
		slot, err := o.currentRolloutSlot(ctx, tx, key, change.TargetID)
		if err != nil {
			return SlotEdit{}, err
		}
		edit := SlotEdit{Slot: slot.DeploymentSlot, Fence: fence, Change: change, Epoch: change.PreviousEpoch + 1}
		if slot.Edit != nil && *slot.Edit == edit {
			if slot.Result != "" {
				return SlotEdit{}, ErrStale
			}
			return edit, nil
		}
		if slot.Epoch != change.PreviousEpoch {
			return SlotEdit{}, ErrStale
		}
		if slot.Edit != nil && (slot.Result == "" || slot.Edit.Change.CommandID == change.CommandID) {
			return SlotEdit{}, ErrConflict
		}
		blocked, err := slotCarriesTraffic(ctx, tx, key, state, slot.DeploymentUID)
		if err != nil {
			return SlotEdit{}, err
		}
		if blocked {
			return SlotEdit{}, ErrConflict
		}
		const reserve = `UPDATE ONLY iori_route.rollout_slots SET epoch = $3, edit = $4, result = NULL, settled_at = NULL
			WHERE scope_key = $1 AND target_id = $2 AND epoch = $5`
		written, err := tx.Exec(ctx, reserve, key.id, slot.TargetID, edit.Epoch, edit, slot.Epoch)
		if err != nil {
			return SlotEdit{}, err
		}
		if written.RowsAffected() != 1 {
			return SlotEdit{}, ErrStale
		}
		return edit, nil
	})
}

// SettleSlotEdit rechecks the same reservation after obtaining terminal owner
// evidence. A successor may settle a fenced predecessor. Publication still
// requires a successful edit for the exact currently open revision.
func (o *FenceOwner) SettleSlotEdit(ctx context.Context, currentFence Fence, edit SlotEdit) error {
	if !edit.valid() {
		return ErrInvalid
	}
	check := func(tx pgx.Tx, key routeKey, state routeState, inventory []store.FenceTarget) (SlotProgress, error) {
		if !state.Open || !o.hasRolloutInventory(inventory) {
			return SlotProgress{}, ErrStale
		}
		slot, err := o.currentRolloutSlot(ctx, tx, key, edit.Slot.TargetID)
		if err != nil {
			return SlotProgress{}, err
		}
		if slot.Edit == nil || *slot.Edit != edit {
			return SlotProgress{}, ErrStale
		}
		return slot, nil
	}
	current, err := withCurrentFence(ctx, o, currentFence, false, check)
	if err != nil || current.Result != "" {
		return err
	}
	result, err := o.config.SlotSettlement.ConfirmSlotSettlement(ctx, o.config.Scope, edit)
	if err != nil || !result.Valid() {
		return ErrUnavailable
	}
	_, err = withCurrentFence(ctx, o, currentFence, false, func(tx pgx.Tx, key routeKey, state routeState, inventory []store.FenceTarget) (struct{}, error) {
		slot, err := check(tx, key, state, inventory)
		if err != nil || slot.Result == result {
			return struct{}{}, err
		}
		if slot.Result != "" {
			return struct{}{}, ErrConflict
		}
		const settle = `UPDATE ONLY iori_route.rollout_slots SET result = $4, settled_at = pg_catalog.clock_timestamp()
			WHERE scope_key = $1 AND target_id = $2 AND epoch = $3 AND result IS NULL`
		written, err := tx.Exec(ctx, settle, key.id, slot.TargetID, edit.Epoch, result)
		if err != nil {
			return struct{}{}, err
		}
		if written.RowsAffected() != 1 {
			return struct{}{}, ErrStale
		}
		return struct{}{}, nil
	})
	return err
}

// ReadSlotProgress gives the currently authorized controller the exact slot
// head, including a predecessor's pending or settled edit after handoff.
func (o *FenceOwner) ReadSlotProgress(ctx context.Context, fence Fence, targetID string) (SlotProgress, error) {
	if !idPattern.MatchString(targetID) {
		return SlotProgress{}, ErrInvalid
	}
	return withCurrentFence(ctx, o, fence, true, func(tx pgx.Tx, key routeKey, _ routeState, inventory []store.FenceTarget) (SlotProgress, error) {
		if !o.hasRolloutInventory(inventory) {
			return SlotProgress{}, ErrStale
		}
		return o.currentRolloutSlot(ctx, tx, key, targetID)
	})
}

// ReadRolloutProgress reads the two slot heads and live traffic at a single
// MVCC snapshot. The result is useful for recovery and selecting a slot;
// only the atomic reservation can authorize the next workload write.
func (o *FenceOwner) ReadRolloutProgress(ctx context.Context, fence Fence) (RolloutProgress, error) {
	if err := o.validate(fence); err != nil {
		return RolloutProgress{}, err
	}
	if len(o.config.RolloutSlots) == 0 {
		return RolloutProgress{}, ErrStale
	}
	progress, err := transactRouteWithWAL(ctx, o.ledger, o.config.Scope, pgx.RepeatableRead, pgx.ReadOnly, store.WithWALLocalFlush, func(tx pgx.Tx, key routeKey) (RolloutProgress, error) {
		state, err := scanRouteState(tx.QueryRow(ctx, routeStateQuery, key.id, key.scope))
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && state.Fence != fence) {
			return RolloutProgress{}, ErrStale
		}
		if err != nil {
			return RolloutProgress{}, err
		}
		slots, err := readRolloutSlots(ctx, tx, key)
		if err != nil {
			return RolloutProgress{}, err
		}
		if !o.matchesRollout(slots) {
			return RolloutProgress{}, ErrConflict
		}
		totals, err := readRolloutTraffic(ctx, tx, key, state)
		if err != nil {
			return RolloutProgress{}, err
		}
		result := RolloutProgress{FenceState: state.FenceState, Slots: make([]RolloutSlotProgress, 0, len(slots))}
		if state.poolCommandID != nil {
			result.PoolCommandID = *state.poolCommandID
		}
		for _, slot := range slots {
			traffic := totals[slot.DeploymentUID]
			result.Slots = append(result.Slots, RolloutSlotProgress{SlotProgress: slot,
				Accepting: traffic.accepting, InFlight: traffic.inFlight})
		}
		return result, nil
	})
	if err != nil {
		return RolloutProgress{}, err
	}
	// Authorize the exact fence immediately before returning the observation,
	// outside the database transaction so an Iori stall cannot hold traffic.
	inventory, err := o.authorize(ctx, fence, true)
	if err != nil {
		return RolloutProgress{}, err
	}
	if !o.hasRolloutInventory(inventory) {
		return RolloutProgress{}, ErrStale
	}
	return progress, nil
}

// ReadReservedSlotEdit exposes only the pending exact edit to its workload
// owner. The owner must still reserve its own command before the native CAS.
func (o *FenceOwner) ReadReservedSlotEdit(ctx context.Context, scope Scope, fence Fence,
	targetID, commandID, changeDigest string) (SlotEdit, error) {
	if scope != o.config.Scope || !idPattern.MatchString(targetID) || !idPattern.MatchString(commandID) ||
		!digestPattern.MatchString(changeDigest) {
		return SlotEdit{}, ErrInvalid
	}
	return withOpenFence(ctx, o, fence, func(tx pgx.Tx, key routeKey, _ routeState, inventory []store.FenceTarget) (SlotEdit, error) {
		if !o.hasRolloutInventory(inventory) {
			return SlotEdit{}, ErrStale
		}
		slot, err := o.currentRolloutSlot(ctx, tx, key, targetID)
		if err != nil {
			return SlotEdit{}, err
		}
		if slot.Edit == nil || slot.Result != "" || slot.Edit.Fence != fence || slot.Edit.Change.CommandID != commandID ||
			slot.Edit.Change.ChangeDigest != changeDigest {
			return SlotEdit{}, ErrStale
		}
		return *slot.Edit, nil
	})
}

// ReadAppliedSlot supplies the workload sampler with a confirmed edit epoch.
// The sampler must bracket its independent Pod and Deployment observation
// with reads of the same applied edit before publishing that epoch as evidence.
func (o *FenceOwner) ReadAppliedSlot(ctx context.Context, fence Fence, targetID string) (SlotEdit, error) {
	if !idPattern.MatchString(targetID) {
		return SlotEdit{}, ErrInvalid
	}
	return withOpenFence(ctx, o, fence, func(tx pgx.Tx, key routeKey, state routeState, inventory []store.FenceTarget) (SlotEdit, error) {
		if !o.hasRolloutInventory(inventory) {
			return SlotEdit{}, ErrStale
		}
		slot, err := o.currentRolloutSlot(ctx, tx, key, targetID)
		if err != nil {
			return SlotEdit{}, err
		}
		if slot.Edit == nil || slot.Result != SlotApplied || slot.Edit.Fence != state.Fence {
			return SlotEdit{}, ErrStale
		}
		return *slot.Edit, nil
	})
}

func (d DeploymentSlot) valid() bool {
	return idPattern.MatchString(d.TargetID) && idPattern.MatchString(d.ClusterID) &&
		idPattern.MatchString(d.NamespaceUID) && idPattern.MatchString(d.DeploymentUID)
}

func (c SlotChange) valid() bool {
	return idPattern.MatchString(c.TargetID) && idPattern.MatchString(c.CommandID) && digestPattern.MatchString(c.ChangeDigest) &&
		c.PreviousEpoch >= 0 && c.PreviousEpoch < math.MaxInt64
}

func (e SlotEdit) valid() bool {
	return e.Slot.valid() && e.Fence.valid() && e.Fence.Revision > 0 && e.Change.valid() &&
		e.Change.TargetID == e.Slot.TargetID && e.Epoch == e.Change.PreviousEpoch+1
}

func canonicalRolloutSlots(slots []DeploymentSlot) ([]DeploymentSlot, bool) {
	if len(slots) != 2 || !slots[0].valid() || !slots[1].valid() ||
		slots[0].TargetID == slots[1].TargetID || slots[0].DeploymentUID == slots[1].DeploymentUID {
		return nil, false
	}
	canonical := slices.Clone(slots)
	slices.SortFunc(canonical, func(a, b DeploymentSlot) int { return cmp.Compare(a.TargetID, b.TargetID) })
	return canonical, true
}

func (o *FenceOwner) hasRolloutInventory(inventory []store.FenceTarget) bool {
	return len(o.config.RolloutSlots) == 2 && o.config.SlotSettlement != nil &&
		slices.Contains(inventory, store.FenceTarget{Kind: "workloads", TargetID: o.config.RolloutSlots[0].TargetID}) &&
		slices.Contains(inventory, store.FenceTarget{Kind: "workloads", TargetID: o.config.RolloutSlots[1].TargetID})
}

func (o *FenceOwner) matchesRollout(slots []SlotProgress) bool {
	return len(slots) == 2 && len(o.config.RolloutSlots) == len(slots) &&
		slots[0].DeploymentSlot == o.config.RolloutSlots[0] && slots[1].DeploymentSlot == o.config.RolloutSlots[1]
}

func (o *FenceOwner) currentRolloutSlot(ctx context.Context, tx pgx.Tx, key routeKey, targetID string) (SlotProgress, error) {
	slots, err := readRolloutSlots(ctx, tx, key)
	if err != nil {
		return SlotProgress{}, err
	}
	if !o.matchesRollout(slots) {
		return SlotProgress{}, ErrConflict
	}
	for _, slot := range slots {
		if slot.TargetID == targetID {
			return slot, nil
		}
	}
	return SlotProgress{}, ErrInvalid
}

func readRolloutSlots(ctx context.Context, tx pgx.Tx, key routeKey) ([]SlotProgress, error) {
	const query = `SELECT target_id, cluster_id, namespace_uid, deployment_uid, epoch, edit, COALESCE(result, ''), settled_at
		FROM ONLY iori_route.rollout_slots WHERE scope_key = $1 ORDER BY target_id LIMIT 3`
	rows, err := tx.Query(ctx, query, key.id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var slots []SlotProgress
	for rows.Next() {
		var slot SlotProgress
		if err := rows.Scan(&slot.TargetID, &slot.ClusterID, &slot.NamespaceUID, &slot.DeploymentUID,
			&slot.Epoch, &slot.Edit, &slot.Result, &slot.SettledAt); err != nil {
			return nil, err
		}
		if !slot.DeploymentSlot.valid() || (slot.Epoch == 0) != (slot.Edit == nil) ||
			(slot.Result == "") != (slot.SettledAt == nil) ||
			(slot.SettledAt != nil && (slot.Edit == nil || slot.SettledAt.Unix() <= 0 ||
				!slot.Result.Valid())) ||
			(slot.Edit != nil && (!slot.Edit.valid() || slot.Edit.Slot != slot.DeploymentSlot || slot.Edit.Epoch != slot.Epoch)) {
			return nil, ErrUnavailable
		}
		slots = append(slots, slot)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(slots) != 0 && (len(slots) != 2 || slots[0].DeploymentUID == slots[1].DeploymentUID) {
		return nil, ErrUnavailable
	}
	return slots, nil
}

// Each request keeps the provenance of the publication that admitted it.
// Missing provenance is ambiguous even if the current pool is empty. Use
// the same definition for the reservation guard and the controller's view.
const rolloutTrafficFacts = `WITH traffic AS (
		SELECT $2::text AS command_id, backend.value AS backend, true AS accepting
		FROM pg_catalog.jsonb_array_elements($3::jsonb) AS backend(value)
		UNION ALL
		SELECT pool_command_id, backend, false FROM ONLY iori_route.requests WHERE scope_key = $1 AND NOT completed
	), facts AS (
		SELECT slot.deployment_uid, traffic.accepting, (
			slot.deployment_uid IS NOT NULL
			AND traffic.backend->>'ClusterID' = slot.cluster_id
			AND traffic.backend->>'NamespaceUID' = slot.namespace_uid
			AND EXISTS (SELECT FROM pg_catalog.jsonb_array_elements(commands.workload_provenance->'Instances') AS item(value)
				WHERE item.value->'Backend' = traffic.backend)
		) IS TRUE AS valid
		FROM traffic
		LEFT JOIN ONLY iori_route.commands AS commands ON commands.scope_key = $1 AND commands.command_id = traffic.command_id
		LEFT JOIN ONLY iori_route.rollout_slots AS slot ON slot.scope_key = $1
			AND slot.deployment_uid = commands.workload_provenance->>'WorkloadUID'
	) `

func slotCarriesTraffic(ctx context.Context, tx pgx.Tx, key routeKey, state routeState, deploymentUID string) (bool, error) {
	const query = rolloutTrafficFacts + `SELECT EXISTS (SELECT FROM facts WHERE NOT valid OR deployment_uid = $4)`
	var blocked bool
	err := tx.QueryRow(ctx, query, key.id, state.poolCommandID, state.pool, deploymentUID).Scan(&blocked)
	return blocked, err
}

type rolloutTraffic struct {
	accepting bool
	inFlight  int64
}

func readRolloutTraffic(ctx context.Context, tx pgx.Tx, key routeKey, state routeState) (map[string]rolloutTraffic, error) {
	const query = rolloutTrafficFacts + `SELECT COALESCE(deployment_uid, ''), valid, pg_catalog.bool_or(accepting),
		pg_catalog.count(*) FILTER (WHERE NOT accepting) FROM facts GROUP BY deployment_uid, valid`
	rows, err := tx.Query(ctx, query, key.id, state.poolCommandID, state.pool)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	totals := make(map[string]rolloutTraffic, 2)
	for rows.Next() {
		var uid string
		var valid bool
		var traffic rolloutTraffic
		if err := rows.Scan(&uid, &valid, &traffic.accepting, &traffic.inFlight); err != nil {
			return nil, err
		}
		if !valid || uid == "" {
			return nil, ErrUnavailable
		}
		totals[uid] = traffic
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return totals, nil
}

// checkRolloutPublication runs under the same lock as reservation and is
// also called for legacy Store.SwitchPool and Store.Restore entry points.
func checkRolloutPublication(ctx context.Context, tx pgx.Tx, key routeKey, command poolCommand, state routeState, change poolChange, evidence *PoolEvidence) error {
	if command == withdrawRoute {
		return nil
	}
	partial := evidence != nil && len(change.Pool) < evidence.DeclaredReplicas
	if partial && command != switchPool {
		return ErrInvalid
	}
	if _, err := tx.Exec(ctx, `SELECT pg_catalog.pg_advisory_xact_lock_shared($1)`, rolloutEnrollmentLock); err != nil {
		return err
	}
	slots, err := readRolloutSlots(ctx, tx, key)
	if err != nil {
		return err
	}
	if len(slots) == 0 {
		if partial {
			return ErrConflict
		}
		var registered bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM ONLY iori_route.rollout_slots)`).Scan(&registered); err != nil {
			return err
		}
		if registered && len(change.Pool) != 0 {
			return ErrConflict
		}
		return nil
	}
	if evidence == nil || evidence.WorkloadUID == "" || evidence.SlotEpoch < 1 ||
		evidence.ValidFrom.IsZero() || evidence.ValidFrom.After(evidence.ObservedAt) {
		return ErrConflict
	}
	for _, slot := range slots {
		if slot.DeploymentUID != evidence.WorkloadUID {
			continue
		}
		if slot.Edit != nil && slot.Result == "" {
			return ErrConflict
		}
		if slot.Edit == nil || slot.Result != SlotApplied || slot.Edit.Fence != change.Fence || slot.Epoch != evidence.SlotEpoch ||
			!evidence.ValidFrom.After(*slot.SettledAt) {
			return ErrStale
		}
		for _, backend := range change.Pool {
			if backend.ClusterID != slot.ClusterID || backend.NamespaceUID != slot.NamespaceUID {
				return ErrConflict
			}
		}
		return checkPoolMaintenance(ctx, tx, key, state, change.Pool, evidence, slot)
	}
	return ErrConflict
}

// checkPoolMaintenance orders publications within each applied epoch, even
// after switching away from the slot. Pruning also requires that epoch to
// own the current pool, which a drain-only edge advance leaves in place.
func checkPoolMaintenance(ctx context.Context, tx pgx.Tx, key routeKey, state routeState, pool []Backend, evidence *PoolEvidence, slot SlotProgress) error {
	partial := len(pool) < evidence.DeclaredReplicas
	if partial && (len(pool) == 0 || len(pool) >= len(state.pool)) {
		return ErrConflict
	}
	if len(state.pool) != 0 && state.poolCommandID == nil {
		return ErrConflict
	}
	const publication = `SELECT command_id, workload_provenance FROM ONLY iori_route.commands
		WHERE scope_key = $1 AND edge_version <= $2 AND workload_provenance->>'WorkloadUID' = $3
			AND workload_provenance->'SlotEpoch' = pg_catalog.to_jsonb($4::bigint)
		ORDER BY edge_version DESC LIMIT 1`
	var previousID string
	var previous PoolEvidence
	err := tx.QueryRow(ctx, publication, key.id, state.EdgeVersion, slot.DeploymentUID, slot.Epoch).Scan(&previousID, &previous)
	if errors.Is(err, pgx.ErrNoRows) {
		if partial {
			return ErrConflict
		}
		return nil
	}
	if err != nil {
		return err
	}
	accepting := state.poolCommandID != nil && previousID == *state.poolCommandID
	if partial && !accepting {
		return ErrConflict
	}
	// An applied epoch authorized every publication for the same full fence,
	// including its controller and protected inventory. Check that the stored
	// observation matches that epoch and, if still accepting, the live pool.
	oldPool, valid := verifiedInstanceBackends(previous.Instances, slot.Edit.Fence)
	if !valid || (accepting && !slices.Equal(oldPool, state.pool)) || previous.TargetID != evidence.TargetID ||
		previous.ComponentID != evidence.ComponentID || !previous.ValidFrom.After(*slot.SettledAt) ||
		previous.ValidFrom.After(previous.ObservedAt) {
		return ErrConflict
	}
	if !evidence.ValidFrom.After(previous.ObservedAt) {
		return ErrStale
	}
	if partial {
		for _, backend := range pool {
			if !slices.Contains(oldPool, backend) {
				return ErrConflict
			}
		}
	}
	return nil
}

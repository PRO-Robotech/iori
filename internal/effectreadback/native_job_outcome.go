// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"context"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

var nativeJobOutcomeTarget = store.FenceTarget{Kind: "jobs", TargetID: "native-jobs"}

type NativeJobOutcomeReader interface {
	ReadNativeOutcome(context.Context, jobledger.NativeJobOutcomeQuery) (*jobledger.OutcomeRecord, error)
	Close()
}

// NativeJobOutcomeConfig installs the local SQL/WAL readback for the exact
// Kind Job target. It shares the ordinary status-evidence placement checks.
type NativeJobOutcomeConfig struct {
	ControllerID string
	Reader       NativeJobOutcomeReader
}

func (n NativeJobOutcomeConfig) valid() bool {
	return ids.IsValid(n.ControllerID, "sva") && n.Reader != nil
}

func (n NativeJobOutcomeConfig) read(ctx context.Context, scope wireScope, items []placedItem, output []statusevidence.ReadEvidence) error {
	if scope.InstallationID != "iori-mvp" || len(items) != 1 || items[0].wire.Target != nativeJobOutcomeTarget ||
		items[0].wire.Kind != statusevidence.KindJob {
		return errUnresolvedTarget
	}
	item := items[0]
	address := store.Address(scope.Address)
	jobScope := jobledger.Scope{InstallationID: scope.InstallationID, OwnerID: nativeJobOutcomeTarget.TargetID,
		TargetID: nativeJobOutcomeTarget.TargetID, Address: address}
	pair := jobledger.Pair{Generation: int64(scope.AssignmentGeneration), Revision: int64(scope.SpecRevision),
		TargetsDigest: scope.ProtectedTargetsDigest}
	selector := jobSelector{ComponentID: item.input.ComponentID, RunKey: item.input.RunKey,
		RunDefinitionDigest: item.input.RunDefinitionDigest, ExecutionRef: item.input.ExecutionEvidenceRef}
	key := jobledger.Key{InstallationID: scope.InstallationID, Address: address, ComponentID: selector.ComponentID, RunKey: selector.RunKey}
	record, err := n.Reader.ReadNativeOutcome(ctx, jobledger.NativeJobOutcomeQuery{Key: key, Pair: pair, ControllerID: n.ControllerID,
		DefinitionDigest: selector.RunDefinitionDigest, ExecutionEvidenceRef: selector.ExecutionRef})
	if err != nil || ctx.Err() != nil || (record != nil && (record.Ticket.Pair != pair || record.Ticket.ControllerID != n.ControllerID)) {
		return errOwnerUnavailable
	}
	row := (jobReadOwner{scope: jobScope}).readItem(workloadReadItem{ItemID: item.wire.ItemID, Target: item.wire.Target, Kind: item.wire.Kind},
		selector, pair, key, record)
	evidence := statusevidence.ReadEvidence{ID: row.ItemID, Kind: row.Kind, Target: row.Target, Result: row.Result}
	if row.Result == statusevidence.Confirmed {
		row.Value.ReadAt = timestamp{time.Now().UTC()}
		if decodeValue(row.Value, item.input, &evidence) != nil {
			return errOwnerUnavailable
		}
	}
	output[item.index] = evidence
	return nil
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const workloadIntentVersion = 1

var (
	errWorkloadCapability = errors.New("ordinary workload requires one exact enrolled component owner")
	errWorkloadUnsettled  = errors.New("protected workload command is awaiting a confirmed outcome")
	errWorkloadStopped    = errors.New("protected workload command stopped without applying")
)

type ordinaryWorkload struct {
	owner       Owner
	fingerprint string
}

// ReconcileOrdinaryWorkloads uses the fresh active target after the controller
// has rechecked every owner gate. The effect owner independently authorizes
// the pair and confirms the native outcome of each exact command.
func (j *Journal) ReconcileOrdinaryWorkloads(ctx context.Context, target *ioriv1.ControllerTarget, enrollment Enrollment) error {
	p, selected, err := selectOrdinaryWorkloads(target, enrollment)
	if err != nil || len(selected) == 0 {
		return err
	}

	j.workloads.Lock()
	defer j.workloads.Unlock()
	var errs []error
	for _, workload := range selected {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		if err := j.reconcileOrdinaryWorkload(ctx, p, enrollment.Binding, workload); err != nil {
			errs = append(errs, fmt.Errorf("workload %s: %w", workload.owner.OrdinaryWorkloadComponentID, err))
		}
	}
	return errors.Join(errs...)
}

func selectOrdinaryWorkloads(target *ioriv1.ControllerTarget, enrollment Enrollment) (pair, []ordinaryWorkload, error) {
	summary, current := target.GetTarget(), target.GetCurrent()
	address := enrollment.Address
	p := pair{Generation: summary.GetGeneration(), Revision: summary.GetRevision(), Digest: target.GetProtectedTargetsDigest()}
	if !p.valid() || summary.GetMode() != activeMode || target.GetPlanState() != "usable" ||
		environmentAddress(summary.GetAddress()) != address || !jwsv1.ValidID(address.AccountID) ||
		!jwsv1.ValidID(address.ProjectID) || !jwsv1.ValidApplicationID(address.ApplicationID) ||
		!jwsv1.ValidEnvironmentID(address.EnvironmentID) || !digestPattern.MatchString(enrollment.Binding) ||
		len(summary.ProtoReflect().GetUnknown()) != 0 || len(summary.GetAddress().ProtoReflect().GetUnknown()) != 0 ||
		len(target.ProtoReflect().GetUnknown()) != 0 || len(target.GetProtectedTargets()) != len(enrollment.Owners) {
		return pair{}, nil, errTargetChanged
	}
	inventory := make([]store.FenceTarget, 0, len(target.GetProtectedTargets()))
	for _, row := range target.GetProtectedTargets() {
		if row == nil || len(row.ProtoReflect().GetUnknown()) != 0 {
			return pair{}, nil, errTargetChanged
		}
		inventory = append(inventory, store.FenceTarget{Kind: row.GetKind(), TargetID: row.GetTargetId()})
	}
	canonical, digest, ok := store.CanonicalFenceTargets(inventory)
	enrolled, enrolledOK := store.SortedFenceTargets(targets(enrollment))
	if !ok || !enrolledOK || digest != p.Digest || !slices.Equal(canonical, enrolled) {
		return pair{}, nil, errTargetChanged
	}
	if summary.Revision == nil && current == nil {
		return p, nil, nil
	}
	if p.Revision <= 0 || current.GetRevision() != p.Revision || len(current.ProtoReflect().GetUnknown()) != 0 {
		return pair{}, nil, errTargetChanged
	}
	normalized, err := spec.NormalizeV1(current.GetSpec(), current.GetNormalizationVersion())
	if err != nil || normalized.Digest != current.GetSpecDigest() || !proto.Equal(normalized.Spec, current.GetSpec()) ||
		len(current.GetSpec().ProtoReflect().GetUnknown()) != 0 ||
		len(current.GetComponentFingerprints()) != len(normalized.Spec.GetComponents()) {
		return pair{}, nil, errTargetChanged
	}

	byComponent := make(map[string]Owner)
	for _, owner := range enrollment.Owners {
		if owner.Address != address || !jwsv1.ValidID(owner.InstallationID) || !jwsv1.ValidID(owner.ControllerID) || owner.Transport == nil {
			return pair{}, nil, errTargetChanged
		}
		id := owner.OrdinaryWorkloadComponentID
		if id == "" {
			continue
		}
		if _, duplicate := byComponent[id]; duplicate || owner.Target.Kind != "workloads" || !componentPattern.MatchString(id) {
			return pair{}, nil, errWorkloadCapability
		}
		byComponent[id] = owner
	}

	var selected []ordinaryWorkload
	for i, component := range normalized.Spec.GetComponents() {
		id := component.GetComponentId()
		fingerprint := normalized.ComponentFingerprints[id]
		row := current.GetComponentFingerprints()[i]
		if row.GetComponentId() != id || row.GetFingerprint() != fingerprint || len(row.ProtoReflect().GetUnknown()) != 0 ||
			len(component.ProtoReflect().GetUnknown()) != 0 {
			return pair{}, nil, errTargetChanged
		}
		if component.GetRoute() != nil || (component.GetKind() != "web" && component.GetKind() != "worker") {
			continue
		}
		owner, found := byComponent[id]
		if !found {
			return pair{}, nil, fmt.Errorf("%s: %w", id, errWorkloadCapability)
		}
		selected = append(selected, ordinaryWorkload{owner: owner, fingerprint: fingerprint})
	}
	return p, selected, nil
}

type workloadIntent struct {
	Version     int                `json:"version"`
	Binding     string             `json:"binding"`
	Scope       ownercontrol.Scope `json:"scope"`
	Pair        pair               `json:"pair"`
	ComponentID string             `json:"componentId"`
	Fingerprint string             `json:"fingerprint"`
}

type workloadIntentRecord struct {
	Intent       workloadIntent `json:"intent"`
	ChangeDigest string         `json:"changeDigest"`
}

func (j *Journal) reconcileOrdinaryWorkload(ctx context.Context, p pair, binding string, workload ordinaryWorkload) error {
	owner := workload.owner
	intent := workloadIntent{Version: workloadIntentVersion, Binding: binding, Scope: owner.Scope, Pair: p,
		ComponentID: owner.OrdinaryWorkloadComponentID, Fingerprint: workload.fingerprint}
	command, err := json.Marshal(intent)
	if err != nil {
		return errJournal
	}
	commandID := fmt.Sprintf("iori-workload-%x", sha256.Sum256(command))
	changeDigest, err := j.freezeWorkloadPreview(ctx, owner, intent)
	if err != nil {
		return err
	}
	receipt, err := owner.executeOrdinaryWorkload(ctx, intent, commandID, changeDigest)
	if err != nil {
		return err
	}
	switch receipt.State {
	case workloadfence.Committed:
		return nil
	case workloadfence.Stopped:
		return errWorkloadStopped
	default:
		return errWorkloadUnsettled
	}
}

// The record remains immutable for a pair. Advancing the authoritative pair
// replaces the cursor for this slot and bounds the journal to one file per owner.
func (j *Journal) freezeWorkloadPreview(ctx context.Context, owner Owner, intent workloadIntent) (string, error) {
	slot := sha256.Sum256([]byte(owner.Target.TargetID))
	path := filepath.Join(j.directory, fmt.Sprintf("%s-workload-%x.json", owner.Address.EnvironmentID, slot))
	old, err := loadWorkloadIntent(path)
	if err != nil {
		return "", err
	}
	if old != nil {
		previous := old.Intent
		if previous.Version != intent.Version || previous.Binding != intent.Binding || previous.Scope != intent.Scope ||
			previous.ComponentID != intent.ComponentID || !previous.Pair.valid() || previous.Pair.Revision <= 0 ||
			!digestPattern.MatchString(previous.Fingerprint) || !digestPattern.MatchString(old.ChangeDigest) {
			return "", errRecoveryRequired
		}
		if previous.Pair == intent.Pair {
			if previous != intent {
				return "", errTargetChanged
			}
			return old.ChangeDigest, nil
		}
		if !intent.Pair.advances(previous.Pair) {
			return "", errTargetChanged
		}
	}

	request := action("preview", intent.Pair)
	request.ComponentID = intent.ComponentID
	digest, err := ownerCall[string](ctx, owner, request, "changeDigest")
	if err != nil {
		return "", err
	}
	if !digestPattern.MatchString(digest) {
		return "", errOwnerResponse
	}
	raw, err := json.Marshal(workloadIntentRecord{Intent: intent, ChangeDigest: digest})
	if err != nil || trustedfile.WritePrivate(path, raw) != nil {
		return "", errJournal
	}
	return digest, nil
}

func loadWorkloadIntent(path string) (*workloadIntentRecord, error) {
	if _, err := os.Lstat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, errJournal
	}
	raw, err := trustedfile.Read(path, maxJournalBytes, true)
	if err != nil {
		return nil, errJournal
	}
	var record workloadIntentRecord
	if json.Unmarshal(raw, &record) != nil {
		return nil, errRecoveryRequired
	}
	encoded, err := json.Marshal(record)
	if err != nil || !bytes.Equal(raw, encoded) {
		return nil, errRecoveryRequired
	}
	return &record, nil
}

type workloadReceipt struct {
	ID           string                     `json:"commandId"`
	ChangeDigest string                     `json:"changeDigest"`
	State        workloadfence.CommandState `json:"state"`
}

func (o Owner) executeOrdinaryWorkload(ctx context.Context, intent workloadIntent, id, digest string) (workloadReceipt, error) {
	if err := ctx.Err(); err != nil {
		return workloadReceipt{}, err
	}
	request := action("execute", intent.Pair)
	request.ComponentID, request.CommandID, request.ChangeDigest = intent.ComponentID, id, digest
	receipt, err := ownerCall[workloadReceipt](ctx, o, request, "command")
	if err != nil {
		return workloadReceipt{}, err
	}
	switch receipt.State {
	case workloadfence.Committed, workloadfence.Stopped, workloadfence.Reserved:
		if receipt.ID == id && receipt.ChangeDigest == digest {
			return receipt, nil
		}
	}
	return workloadReceipt{}, errOwnerResponse
}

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
	component   *ioriv1.ComponentSpec
	fingerprint string
}

// ReconcileOrdinaryWorkloads uses the fresh active target after the controller
// has rechecked every owner gate. The effect owner independently authorizes
// the pair and confirms the native outcome of each exact command.
func (j *Journal) ReconcileOrdinaryWorkloads(ctx context.Context, target *ioriv1.ControllerTarget, enrollment Enrollment) error {
	_, err := j.reconcileWorkloads(ctx, target, enrollment, false)
	return err
}

// RecoverOrdinaryWorkloads only sends the exact intent already durable in the
// journal. Missing intents and older pairs leave the owner untouched.
func (j *Journal) RecoverOrdinaryWorkloads(ctx context.Context, target *ioriv1.ControllerTarget, enrollment Enrollment) (bool, error) {
	return j.reconcileWorkloads(ctx, target, enrollment, true)
}

func (j *Journal) reconcileWorkloads(ctx context.Context, target *ioriv1.ControllerTarget, enrollment Enrollment, recoverOnly bool) (bool, error) {
	p, selected, err := selectOrdinaryWorkloads(target, enrollment)
	if err != nil || len(selected) == 0 {
		return false, err
	}

	release, err := j.workloads.acquire(ctx, enrollment.Address.EnvironmentID)
	if err != nil {
		return false, err
	}
	defer release()
	recovered := false
	var errs []error
	for _, workload := range selected {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		found, err := j.reconcileOrdinaryWorkload(ctx, target, p, enrollment.Binding, workload, recoverOnly)
		recovered = recovered || found
		if err != nil {
			errs = append(errs, fmt.Errorf("workload %s: %w", workload.owner.OrdinaryWorkloadComponentID, err))
		}
	}
	return recovered, errors.Join(errs...)
}

func activeRevisionSpec(target *ioriv1.ControllerTarget, enrollment Enrollment) (pair, *spec.Normalized, error) {
	return enrolledRevisionSpec(target, enrollment, activeMode)
}

func enrolledRevisionSpec(target *ioriv1.ControllerTarget, enrollment Enrollment, mode string) (pair, *spec.Normalized, error) {
	summary, current := target.GetTarget(), target.GetCurrent()
	address := enrollment.Address
	p := pair{Generation: summary.GetGeneration(), Revision: summary.GetRevision(), Digest: target.GetProtectedTargetsDigest()}
	if !p.valid() || summary.GetMode() != mode || target.GetPlanState() != "usable" ||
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

	for _, owner := range enrollment.Owners {
		if owner.Address != address || !jwsv1.ValidID(owner.InstallationID) || !jwsv1.ValidID(owner.ControllerID) || owner.Transport == nil {
			return pair{}, nil, errTargetChanged
		}
	}
	for i, component := range normalized.Spec.GetComponents() {
		id := component.GetComponentId()
		row := current.GetComponentFingerprints()[i]
		if row.GetComponentId() != id || row.GetFingerprint() != normalized.ComponentFingerprints[id] ||
			len(row.ProtoReflect().GetUnknown()) != 0 || len(component.ProtoReflect().GetUnknown()) != 0 {
			return pair{}, nil, errTargetChanged
		}
	}
	return p, &normalized, nil
}

func selectOrdinaryWorkloads(target *ioriv1.ControllerTarget, enrollment Enrollment) (pair, []ordinaryWorkload, error) {
	p, normalized, err := activeRevisionSpec(target, enrollment)
	if err != nil || normalized == nil {
		return p, nil, err
	}
	byComponent := make(map[string]Owner)
	for _, owner := range enrollment.Owners {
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
	for _, component := range normalized.Spec.GetComponents() {
		id := component.GetComponentId()
		if component.GetRoute() != nil || (component.GetKind() != "web" && component.GetKind() != "worker") {
			continue
		}
		if owner, found := byComponent[id]; found {
			selected = append(selected, ordinaryWorkload{owner: owner, component: component, fingerprint: normalized.ComponentFingerprints[id]})
		}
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

func (j *Journal) reconcileOrdinaryWorkload(ctx context.Context, target *ioriv1.ControllerTarget, p pair, binding string,
	workload ordinaryWorkload, recoverOnly bool,
) (bool, error) {
	owner := workload.owner
	intent := workloadIntent{Version: workloadIntentVersion, Binding: binding, Scope: owner.Scope, Pair: p,
		ComponentID: owner.OrdinaryWorkloadComponentID, Fingerprint: workload.fingerprint}
	command, err := json.Marshal(intent)
	if err != nil {
		return false, errJournal
	}
	commandID := fmt.Sprintf("iori-workload-%x", sha256.Sum256(command))
	slot := sha256.Sum256([]byte(owner.Target.TargetID))
	path := filepath.Join(j.directory, fmt.Sprintf("%s-workload-%x.json", owner.Address.EnvironmentID, slot))
	changeDigest, err := j.frozenWorkloadPreview(path, intent)
	if err != nil {
		return false, err
	}
	if recoverOnly {
		if changeDigest == "" {
			return false, nil
		}
		receipt, err := owner.recoverWorkload(ctx, intent.Pair, intent.ComponentID, commandID, changeDigest)
		if err != nil || receipt == nil {
			return false, err
		}
		return true, receipt.confirmed(commandID, changeDigest)
	}
	if changeDigest == "" {
		if owner.PrepareOrdinaryWorkloadPlan != nil {
			if err := owner.PrepareOrdinaryWorkloadPlan(ctx, proto.CloneOf(target)); err != nil {
				return false, err
			}
		}
		changeDigest, err = freezeWorkloadPreview(ctx, owner, path, intent)
		if err != nil {
			return false, err
		}
	}
	receipt, err := owner.executeWorkload(ctx, intent.Pair, intent.ComponentID, commandID, changeDigest)
	if err != nil {
		return false, err
	}
	return false, receipt.confirmed(commandID, changeDigest)
}

func (j *Journal) frozenWorkloadPreview(path string, intent workloadIntent) (string, error) {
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
			// The previous writer may have stopped after rename and before
			// syncing the directory. A visible file alone is insufficient.
			if err := j.syncDirectory(); err != nil {
				return "", err
			}
			return old.ChangeDigest, nil
		}
		if !intent.Pair.advances(previous.Pair) {
			return "", errTargetChanged
		}
	}

	return "", nil
}

// The record remains immutable for a pair. Advancing the authoritative pair
// replaces the cursor for this slot and bounds the journal to one file per owner.
func freezeWorkloadPreview(ctx context.Context, owner Owner, path string, intent workloadIntent) (string, error) {
	digest, err := owner.previewWorkload(ctx, intent.Pair, intent.ComponentID)
	if err != nil {
		return "", err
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

func (r workloadReceipt) confirmed(id, digest string) error {
	if r.ID != id || r.ChangeDigest != digest {
		return errOwnerResponse
	}
	switch r.State {
	case workloadfence.Committed:
		return nil
	case workloadfence.Stopped:
		return errWorkloadStopped
	case workloadfence.Reserved:
		return errWorkloadUnsettled
	default:
		return errOwnerResponse
	}
}

func (o Owner) previewWorkload(ctx context.Context, p pair, component string) (string, error) {
	request := action("preview", p)
	request.ComponentID = component
	digest, err := ownerCall[string](ctx, o, request, "changeDigest")
	if err == nil && !digestPattern.MatchString(digest) {
		return "", errOwnerResponse
	}
	return digest, err
}

func (o Owner) executeWorkload(ctx context.Context, p pair, component, id, digest string) (workloadReceipt, error) {
	if err := ctx.Err(); err != nil {
		return workloadReceipt{}, err
	}
	request := action("execute", p)
	request.ComponentID, request.CommandID, request.ChangeDigest = component, id, digest
	return ownerCall[workloadReceipt](ctx, o, request, "command")
}

type workloadRecovery struct {
	Found   bool             `json:"found"`
	Command *workloadReceipt `json:"command,omitempty"`
}

func (o Owner) recoverWorkload(ctx context.Context, p pair, component, id, digest string) (*workloadReceipt, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	request := action("recover", p)
	request.ComponentID, request.CommandID, request.ChangeDigest = component, id, digest
	result, err := ownerCall[workloadRecovery](ctx, o, request, "recovery")
	if err != nil {
		return nil, err
	}
	if result.Found != (result.Command != nil) {
		return nil, errOwnerResponse
	}
	return result.Command, nil
}

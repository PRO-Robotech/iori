// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobplatform

import (
	"context"
	"encoding/json"
	"time"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/workloadplans"
)

const readRetainedJobPlan = "readRetainedJobPlan"

type retainedJobPlanInput struct {
	Gate             gateWire `json:"gate"`
	Key              keyWire  `json:"key"`
	DefinitionDigest string   `json:"definitionDigest"`
	ChangeDigest     string   `json:"changeDigest"`
	ImageDigest      string   `json:"imageDigest"`
	Slot             slotWire `json:"slot"`
}

type retainedJobPlanData struct {
	protectedJobDeliveryData
	SnapshotDigest string `json:"snapshotDigest"`
	ApprovedAt     string `json:"approvedAt"`
	ReadAt         string `json:"readAt"`
}

func retainedPlanSelection(ticket jobledger.Ticket) workloadplans.JobPlanSelection {
	return workloadplans.JobPlanSelection{
		Gate: jobledger.Gate{Scope: ticket.Scope, Pair: ticket.Pair, ControllerID: ticket.ControllerID, Open: true},
		Key:  ticket.Key,
	}
}

func (r retainedJobPlanInput) selection() workloadplans.JobPlanSelection {
	return workloadplans.JobPlanSelection{Gate: r.Gate.ledgerGate(), Key: r.Key.ledgerKey()}
}

func (r retainedJobPlanInput) installedSelection() (protectedJobDeliverySelection, error) {
	saved := r.selection()
	selection, err := installedJobRunSelection(saved.Gate, saved.Key, r.DefinitionDigest)
	if err != nil || jobledger.Slot(r.Slot).Name != jobledger.JobName(saved.Key) ||
		!validSlot(jobledger.Slot(r.Slot), saved.Key) || r.Slot.ClusterID != "iori-kind" || !jwsv1.ValidJTI(r.Slot.NamespaceUID) ||
		!sha256Pattern.MatchString(r.ChangeDigest) || !sha256Pattern.MatchString(r.ImageDigest) {
		return protectedJobDeliverySelection{}, jobledger.ErrDenied
	}
	return selection, nil
}

func (r retainedJobPlanInput) matches(record *workloadplans.ApprovedJobPlan) bool {
	return record != nil && record.Selection == r.selection() && record.Plan.Slot == jobledger.Slot(r.Slot) &&
		record.DefinitionDigest == r.DefinitionDigest && record.ChangeDigest == r.ChangeDigest && record.Plan.ImageDigest == r.ImageDigest
}

// ReadRetainedJobPlan reads the immutable plan for the owner's original
// WAL-confirmed ticket. It cannot select a new run or authorize its delivery.
func (c *Client) ReadRetainedJobPlan(ctx context.Context, ticket jobledger.Ticket) (*workloadplans.ApprovedJobPlan, error) {
	if ctx == nil || ctx.Err() != nil || c == nil || !c.protectedLaunch {
		return nil, jobledger.ErrUnavailable
	}
	if !validTicket(ticket) || ticket.Scope.InstallationID != "iori-mvp" ||
		ticket.Scope.OwnerID != "native-jobs" || ticket.Scope.TargetID != "native-jobs" {
		return nil, jobledger.ErrDenied
	}
	exact := retainedPlanSelection(ticket)
	input := retainedJobPlanInput{Gate: wireGate(exact.Gate), Key: wireKey(exact.Key), DefinitionDigest: ticket.DefinitionDigest,
		ChangeDigest: ticket.ChangeDigest, ImageDigest: ticket.ImageDigest, Slot: slotWire(ticket.Slot)}
	installed, err := input.installedSelection()
	if err != nil {
		return nil, err
	}
	reply, err := c.read(ctx, readRetainedJobPlan, input, true)
	if err != nil {
		return nil, err
	}
	var data retainedJobPlanData
	if !decodeExactPlanInput(reply.Data, &data) || !sha256Pattern.MatchString(data.SnapshotDigest) {
		return nil, jobledger.ErrUnavailable
	}
	delivery, _, err := data.delivery(installed)
	approved, approvedOK := parseUTC(data.ApprovedAt)
	readAt, readOK := parseUTC(data.ReadAt)
	observedAt, _ := parseUTC(reply.ObservedAt)
	if err != nil || !approvedOK || !readOK || readAt.Before(approved) ||
		readAt.Before(observedAt.Add(-maxReceiptAge)) || readAt.After(observedAt.Add(clockSkew)) || ctx.Err() != nil {
		return nil, jobledger.ErrUnavailable
	}
	plan := &workloadplans.ApprovedJobPlan{
		Selection:        workloadplans.JobPlanSelection{Gate: delivery.Run.Gate, Key: delivery.Run.Key},
		Plan:             jobledger.Plan{Slot: delivery.Run.Slot, ImageDigest: delivery.ImageDigest, PodTemplate: delivery.PodTemplate},
		DefinitionDigest: delivery.Run.DefinitionDigest, ChangeDigest: delivery.Run.ChangeDigest,
		ManifestDigest: delivery.ManifestDigest, SnapshotDigest: data.SnapshotDigest,
		DeliveryProfile: data.Profile, ApprovedAt: approved, ReadAt: readAt,
	}
	if !input.matches(plan) {
		return nil, jobledger.ErrUnavailable
	}
	return plan, nil
}

func (cfg InstalledJobPlanOwnerConfig) readRetainedPlan(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
	var input retainedJobPlanInput
	if !decodeExactPlanInput(raw, &input) {
		return nil, jobledger.ErrInvalid
	}
	installed, err := input.installedSelection()
	if err != nil || !cfg.authorizesPlanScope(installed) {
		return nil, jobledger.ErrDenied
	}
	record, err := cfg.Plans.FindApprovedJobPlan(ctx, input.selection())
	if err != nil {
		return nil, err
	}
	if !input.matches(record) || !sha256Pattern.MatchString(record.SnapshotDigest) ||
		record.ApprovedAt.IsZero() || record.ReadAt.Before(record.ApprovedAt) {
		return nil, jobledger.ErrDenied
	}
	if ctx.Err() != nil {
		return nil, jobledger.ErrUnavailable
	}
	if cfg.VerifyKubernetesVersion != nil {
		if err := cfg.VerifyKubernetesVersion(ctx); err != nil {
			return nil, err
		}
	}
	if ctx.Err() != nil {
		return nil, jobledger.ErrUnavailable
	}
	scope := installed.Scope.ledgerScope()
	identity, err := cfg.ReadRetainedIdentity(ctx, scope.Address.AccountID, scope.Address.ApplicationID)
	if err != nil || ctx.Err() != nil || !matchesRetainedPlanIdentity(input, scope, identity) {
		return nil, jobledger.ErrUnavailable
	}
	boundPlans := installedJobPlans{identity: identity}
	if err := boundPlans.confirm(*record); err != nil {
		return nil, err
	}
	current, err := cfg.ReadRetainedIdentity(ctx, scope.Address.AccountID, scope.Address.ApplicationID)
	if err != nil || current != identity || ctx.Err() != nil {
		return nil, jobledger.ErrUnavailable
	}
	data := retainedJobPlanData{
		protectedJobDeliveryData: protectedJobDeliveryData{
			Gate: input.Gate, Key: input.Key, DefinitionDigest: record.DefinitionDigest, ChangeDigest: record.ChangeDigest,
			Slot: slotWire(record.Plan.Slot), ImageDigest: record.Plan.ImageDigest, ManifestDigest: record.ManifestDigest,
			PodTemplate: record.Plan.PodTemplate, Profile: record.DeliveryProfile,
		},
		SnapshotDigest: record.SnapshotDigest, ApprovedAt: record.ApprovedAt.UTC().Format(time.RFC3339Nano),
		ReadAt: record.ReadAt.UTC().Format(time.RFC3339Nano),
	}
	return json.Marshal(data)
}

func matchesRetainedPlanIdentity(input retainedJobPlanInput, scope jobledger.Scope, identity kubeobserve.ProfileIdentityQuery) bool {
	return identity.ClusterID == input.Slot.ClusterID && identity.AccountID == scope.Address.AccountID &&
		identity.ApplicationID == scope.Address.ApplicationID && string(identity.NamespaceUID) == input.Slot.NamespaceUID &&
		jwsv1.ValidJTI(string(identity.ServiceAccountUID)) && identity.ServiceAccountUID != identity.NamespaceUID
}

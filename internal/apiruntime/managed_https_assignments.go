// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/issuercontrol"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type managedIssuerRepository interface {
	ReadManagedIssuer(context.Context, store.ManagedIssuerSlot) (*store.ManagedIssuerRecord, error)
	ReadManagedIssuerRef(context.Context, string, string, string) (*store.ManagedIssuerRecord, error)
	ListManagedIssuers(context.Context, string, string, int) ([]store.ManagedIssuerRecord, error)
	CompareManagedIssuer(context.Context, *store.ManagedIssuerRecord, store.ManagedIssuerRecord) error
	ReportManagedIssuer(context.Context, store.ManagedIssuerRecord, string) error
	ReadEnvironmentDeletionIntent(context.Context, store.Address) (*store.EnvironmentDeletionIntent, error)
}

// All effect authority is durable. The local cursors are scheduling hints only.
// Parallel API replicas may rediscover an address, with WAL-confirmed compare
// and report protecting each assignment against supersession.
type managedIssuerAuthority struct {
	projection            nativeWorkloadProjection
	repo                  managedIssuerRepository
	scans                 sync.Mutex
	afterProject, afterID string
	waiting               []store.Address
}

var _ issuercontrol.AssignmentAPI = (*managedIssuerAuthority)(nil)
var _ managedIssuerRepository = (*store.Store)(nil)

func (a *managedIssuerAuthority) slot(address store.Address) store.ManagedIssuerSlot {
	return store.ManagedIssuerSlot{InstallationID: a.projection.installationID, Address: address, ComponentID: a.projection.config.ComponentID}
}

func (a *managedIssuerAuthority) decode(record store.ManagedIssuerRecord) (issuercontrol.AssignmentIntent, error) {
	var intent issuercontrol.AssignmentIntent
	if json.Unmarshal(record.Payload, &intent) != nil || intent.Validate() != nil ||
		record.Slot != a.slot(store.Address(intent.Target.Address)) || record.Slot.InstallationID != intent.InstallationID ||
		record.Slot.ComponentID != intent.Target.ComponentID || intent.ClusterID != a.projection.cluster ||
		record.Generation != intent.Revision.Generation || record.Revision != intent.Revision.Revision ||
		record.TargetsDigest != intent.Revision.TargetsDigest || record.SpecDigest != intent.SpecDigest ||
		record.ID != intent.Ref.ID || record.Digest != intent.Ref.Digest || record.DeploymentUID != intent.Target.Deployment.UID ||
		record.Action != string(intent.Action) {
		return issuercontrol.AssignmentIntent{}, issuercontrol.ErrInvalidAssignment
	}
	raw, err := json.Marshal(intent)
	if err != nil || !bytes.Equal(raw, record.Payload) {
		return issuercontrol.AssignmentIntent{}, issuercontrol.ErrInvalidAssignment
	}
	if record.IssuerUID != "" || record.Completed || intent.Action == issuercontrol.AssignmentRetire {
		result := issuercontrol.AssignmentResult{Ref: intent.Ref, Action: intent.Action, IssuerUID: record.IssuerUID}
		if err := result.ValidateFor(intent); err != nil {
			return issuercontrol.AssignmentIntent{}, err
		}
	}
	return intent, nil
}

// scan gives ongoing reconciliation and new discovery independent shares of a
// bounded batch. An unavailable application never implies an empty desired set.
func (a *managedIssuerAuthority) scan(ctx context.Context) ([]store.Address, error) {
	a.scans.Lock()
	defer a.scans.Unlock()
	const half = issuercontrol.AssignmentBatchLimit / 2
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	r := a.projection
	records, err := a.repo.ListManagedIssuers(ctx, r.installationID, a.afterID, half)
	if err != nil || len(records) > half {
		return nil, issuercontrol.ErrInvalidAssignment
	}
	if len(a.waiting) == 0 {
		page, err := r.assignments.ListVaultWorkloadCandidates(ctx, r.config.Installation, a.afterProject)
		if err != nil || len(page.Candidates) > store.MaxControllerTargets || ctx.Err() != nil {
			return nil, issuercontrol.ErrInvalidAssignment
		}
		for _, item := range page.Candidates {
			if item.JobComponentID == "" && item.Address.AccountID != r.config.Installation.ControllerHomeAccountID {
				a.waiting = append(a.waiting, item.Address)
			}
		}
		a.afterProject = page.NextProjectID
	}
	seen := make(map[store.Address]bool)
	addresses := make([]store.Address, 0, issuercontrol.AssignmentBatchLimit)
	add := func(address store.Address) {
		if !seen[address] {
			seen[address] = true
			addresses = append(addresses, address)
		}
	}
	a.afterID = ""
	if len(records) == half {
		a.afterID = records[len(records)-1].ID
	}
	for _, record := range records {
		if record.Slot != a.slot(record.Slot.Address) {
			return nil, issuercontrol.ErrInvalidAssignment
		}
		add(record.Slot.Address)
	}
	for len(a.waiting) > 0 && len(addresses) < issuercontrol.AssignmentBatchLimit {
		add(a.waiting[0])
		a.waiting = a.waiting[1:]
	}
	return addresses, nil
}

func (a *managedIssuerAuthority) Pull(ctx context.Context) ([]issuercontrol.AssignmentIntent, error) {
	addresses, err := a.scan(ctx)
	if err != nil {
		return nil, err
	}
	resolved := make([]*issuercontrol.AssignmentIntent, len(addresses))
	var group errgroup.Group
	group.SetLimit(4)
	for i, address := range addresses {
		group.Go(func() error {
			intent, err := a.selectIntent(ctx, a.slot(address))
			if err == nil {
				resolved[i] = intent
			}
			return err
		})
	}
	err = group.Wait()
	batch := make([]issuercontrol.AssignmentIntent, 0, len(addresses))
	for _, intent := range resolved {
		if intent != nil {
			batch = append(batch, *intent)
		}
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if len(batch) == 0 && err != nil {
		return nil, err
	}
	if err := issuercontrol.ValidateAssignmentBatch(a.projection.installationID, a.projection.cluster, batch); err != nil {
		return nil, err
	}
	return batch, nil
}

func (a *managedIssuerAuthority) selectIntent(ctx context.Context, slot store.ManagedIssuerSlot) (*issuercontrol.AssignmentIntent, error) {
	current, err := a.repo.ReadManagedIssuer(ctx, slot)
	if err != nil {
		return nil, err
	}
	desired, err := a.desired(ctx, slot, current)
	if err != nil || desired == nil {
		return nil, err
	}
	uid := ""
	if current != nil {
		desired.Ref = issuercontrol.AssignmentRef{ID: current.ID}
		same, err := issuercontrol.NewAssignmentIntent(*desired)
		if err != nil {
			return nil, err
		}
		if same.Ref.Digest == current.Digest {
			return &same, nil
		}
		if current.Action == string(issuercontrol.AssignmentEnsure) {
			uid = current.IssuerUID
		}
	}
	desired.Ref = issuercontrol.AssignmentRef{ID: uuid.NewString()}
	next, err := issuercontrol.NewAssignmentIntent(*desired)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(next)
	if err != nil {
		return nil, err
	}
	record := store.ManagedIssuerRecord{Slot: slot, Generation: next.Revision.Generation, Revision: next.Revision.Revision,
		TargetsDigest: next.Revision.TargetsDigest, SpecDigest: next.SpecDigest, DeploymentUID: next.Target.Deployment.UID,
		ID: next.Ref.ID, Digest: next.Ref.Digest, Action: string(next.Action), IssuerUID: uid, Payload: raw}
	if err := a.repo.CompareManagedIssuer(ctx, current, record); err != nil {
		return nil, err
	}
	return &next, nil
}

func (a *managedIssuerAuthority) read(ctx context.Context, ref issuercontrol.AssignmentRef) (*store.ManagedIssuerRecord, issuercontrol.AssignmentIntent, error) {
	if err := ref.Validate(); err != nil {
		return nil, issuercontrol.AssignmentIntent{}, err
	}
	record, err := a.repo.ReadManagedIssuerRef(ctx, a.projection.installationID, ref.ID, ref.Digest)
	if err != nil || record == nil || record.ID != ref.ID || record.Digest != ref.Digest || ctx.Err() != nil {
		return nil, issuercontrol.AssignmentIntent{}, issuercontrol.ErrInvalidAssignment
	}
	intent, err := a.decode(*record)
	return record, intent, err
}

func (a *managedIssuerAuthority) confirm(ctx context.Context, record *store.ManagedIssuerRecord, intent issuercontrol.AssignmentIntent) error {
	if intent.Action == issuercontrol.AssignmentRetire && record.Completed {
		return issuercontrol.ErrInvalidAssignment
	}
	desired, err := a.desired(ctx, record.Slot, record)
	if err != nil || desired == nil {
		return issuercontrol.ErrInvalidAssignment
	}
	desired.Ref = intent.Ref
	if desired.Validate() != nil {
		return issuercontrol.ErrInvalidAssignment
	}
	closing, _, err := a.read(ctx, intent.Ref)
	if err != nil || closing.Completed != record.Completed || closing.IssuerUID != record.IssuerUID {
		return issuercontrol.ErrInvalidAssignment
	}
	return ctx.Err()
}

func (a *managedIssuerAuthority) Recheck(ctx context.Context, ref issuercontrol.AssignmentRef) (issuercontrol.AssignmentPermit, error) {
	deadline := time.Now().UTC().Add(issuercontrol.AssignmentPermitLifetime)
	record, intent, err := a.read(ctx, ref)
	if err != nil || a.confirm(ctx, record, intent) != nil || !time.Now().Before(deadline) {
		return issuercontrol.AssignmentPermit{}, issuercontrol.ErrInvalidAssignment
	}
	return issuercontrol.AssignmentPermit{Ref: ref, ValidUntil: deadline}, nil
}

func (a *managedIssuerAuthority) Report(ctx context.Context, result issuercontrol.AssignmentResult) error {
	record, intent, err := a.read(ctx, result.Ref)
	if err != nil || result.ValidateFor(intent) != nil || record.IssuerUID != "" && record.IssuerUID != result.IssuerUID {
		return issuercontrol.ErrInvalidAssignment
	}
	if record.Completed {
		return nil
	}
	if err := a.confirm(ctx, record, intent); err != nil {
		return err
	}
	return a.repo.ReportManagedIssuer(ctx, *record, result.IssuerUID)
}

// lookup never requests an effect. The API returns a UID only for the exact
// active workload lifetime reported by the issuer, before withdrawal begins.
func (a *managedIssuerAuthority) lookup(ctx context.Context, state store.AssignmentState) (*service.ManagedIssuerRead, error) {
	pin := a.projection.config.Installation
	active, latest := state.Active, state.Latest
	if active == nil || latest == nil || state.Current == nil || active.ActivatedAt == nil || latest.ActivatedAt == nil ||
		active.Generation != latest.Generation || active.ControllerSubjectID != latest.ControllerSubjectID ||
		active.ControllerHomeAccountID != latest.ControllerHomeAccountID ||
		active.TargetsDigest != latest.TargetsDigest || !slices.Equal(active.Targets, latest.Targets) ||
		active.ControllerSubjectID != pin.ControllerSubjectID ||
		active.ControllerHomeAccountID != pin.ControllerHomeAccountID || state.Address.AccountID == pin.ControllerHomeAccountID ||
		len(active.Targets) != 1 || active.Targets[0] != (store.FenceTarget{Kind: "workloads", TargetID: pin.TargetID}) {
		return nil, nil
	}
	slot := a.slot(state.Address)
	record, err := a.repo.ReadManagedIssuer(ctx, slot)
	if err != nil || record == nil {
		return nil, err
	}
	if record.Slot != slot {
		return nil, issuercontrol.ErrInvalidAssignment
	}
	if record.Action != string(issuercontrol.AssignmentEnsure) || !record.Completed ||
		record.Generation != active.Generation || record.Revision != state.Current.Revision ||
		record.SpecDigest != state.Current.Digest || record.TargetsDigest != active.TargetsDigest {
		return nil, nil
	}
	intent, err := a.decode(*record)
	if err != nil {
		return nil, err
	}
	// Read the deletion intent after the issuer receipt. A prepared withdrawal
	// stops issuance while the issuer controller still owns the current receipt.
	deletion, err := a.repo.ReadEnvironmentDeletionIntent(ctx, slot.Address)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if deletion != nil {
		return nil, nil
	}
	return &service.ManagedIssuerRead{
		InstallationID: slot.InstallationID, AssignmentID: intent.Ref.ID, AssignmentDigest: intent.Ref.Digest,
		Status: &ioriv1.ManagedHTTPSIssuerStatus{
			ComponentId: slot.ComponentID, ClusterId: intent.ClusterID, NamespaceUid: intent.Target.Deployment.NamespaceUID,
			DeploymentUid: record.DeploymentUID, ServiceAccountUid: string(intent.Target.ServiceAccountUID), IssuerUid: record.IssuerUID,
			Generation: record.Generation, Revision: record.Revision, SpecDigest: record.SpecDigest, ProtectedTargetsDigest: record.TargetsDigest,
		},
	}, nil
}

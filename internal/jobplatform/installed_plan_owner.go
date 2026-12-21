// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobplatform

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadplans"
)

type InstalledJobPlanSelection struct {
	Scope       jobledger.Scope
	ComponentID string
}

type InstalledJobPlanScope struct {
	Identity         kubeobserve.ProfileIdentityQuery
	Definitions      JobDefinitionReader
	TrustedAdmission TrustedJobAdmissionVerifier
	Material         effectreadback.WorkloadProfileVerifier
	Renderer         *deploymentrender.JobRenderer
}

type InstalledJobPlanOwnerConfig struct {
	ControllerID            string
	ControllerHomeAccountID string
	ReaderURI               string
	PublisherURI            string
	DeliveryReaderURIs      []string
	KubernetesVersion       string
	VerifyKubernetesVersion func(context.Context) error
	Timeout                 time.Duration
	Plans                   ProtectedJobPlanStore
	MigrationApprovals      JobMigrationApprovalStore
	Resolve                 func(context.Context, InstalledJobPlanSelection) (InstalledJobPlanScope, error)
	ReadRetainedIdentity    func(context.Context, string, string) (kubeobserve.ProfileIdentityQuery, error)
}

const installedJobPlanControllerURI = "spiffe://iori-kind.local/ns/prt-iori/sa/iori-controller-to-proxy"

// NewInstalledJobPlanOwner serves the existing protected plan protocol for
// the Kind installation. An authenticated request supplies a selection. The
// resolver and each protected operation confirm the exact installed scope.
func NewInstalledJobPlanOwner(cfg InstalledJobPlanOwnerConfig) (http.Handler, http.Handler, error) {
	if !ids.IsValid(cfg.ControllerID, "sva") || !ids.IsValid(cfg.ControllerHomeAccountID, "acc") ||
		!ownerhttp.ValidPeerURI(cfg.ReaderURI) || !ownerhttp.ValidPeerURI(cfg.PublisherURI) ||
		(cfg.ReaderURI == cfg.PublisherURI && cfg.ReaderURI != installedJobPlanControllerURI) ||
		cfg.KubernetesVersion != ProtectedKindJobTemplateKubernetesVersion || cfg.Timeout <= 0 || cfg.Timeout > 3*time.Second ||
		cfg.Plans == nil || cfg.Resolve == nil || len(cfg.DeliveryReaderURIs) == 0 {
		return nil, nil, jobledger.ErrInvalid
	}
	deliveryPeers := slices.Clone(cfg.DeliveryReaderURIs)
	for index, peer := range deliveryPeers {
		if !ownerhttp.ValidPeerURI(peer) || peer == cfg.ReaderURI || peer == cfg.PublisherURI || slices.Contains(deliveryPeers[:index], peer) {
			return nil, nil, jobledger.ErrInvalid
		}
	}
	if cfg.MigrationApprovals != nil && (cfg.ReaderURI != installedJobPlanControllerURI ||
		cfg.PublisherURI == installedJobPlanAPIURI || slices.Contains(deliveryPeers, installedJobPlanAPIURI)) {
		return nil, nil, jobledger.ErrInvalid
	}
	if cfg.ReadRetainedIdentity != nil && cfg.ReaderURI != installedJobPlanControllerURI {
		return nil, nil, jobledger.ErrInvalid
	}
	owner := protectedPlanOwner{config: ProtectedPlanOwnerConfig{Timeout: cfg.Timeout, VerifyKubernetesVersion: cfg.VerifyKubernetesVersion}}
	readOperations := map[string]planOperation{
		readProtectedPlan: cfg.operation(readProtectedPlan, (*protectedPlanOwner).read),
		verifyProtected:   cfg.operation(verifyProtected, (*protectedPlanOwner).verify),
		verifyTrusted:     cfg.operation(verifyTrusted, (*protectedPlanOwner).verifyTrusted),
		verifyActivated:   cfg.operation(verifyActivated, (*protectedPlanOwner).verifyActivated),
	}
	if cfg.ReadRetainedIdentity != nil {
		readOperations[readRetainedJobPlan] = cfg.readRetainedPlan
	}
	read := owner.handler(ProtectedPlanPath, []string{cfg.ReaderURI}, maxProtectedPlanRequest, readOperations)
	delivery := owner.handler(ProtectedJobDeliveryPath, deliveryPeers, maxProtectedJobDeliveryRequest, map[string]planOperation{
		readProtectedJobDelivery: cfg.operation(readProtectedJobDelivery, (*protectedPlanOwner).readDelivery),
	})
	admission := owner.handler(NativeJobAdmissionPlanPath, []string{cfg.ReaderURI}, maxProtectedJobDeliveryRequest, map[string]planOperation{
		readProtectedJobDelivery: cfg.operation(readProtectedJobDelivery, (*protectedPlanOwner).readDelivery),
	})
	publish := owner.handler(ProtectedPlanPublishPath, []string{cfg.PublisherURI}, maxProtectedPlanRequest, map[string]planOperation{
		publishProtectedPlan: cfg.operation(publishProtectedPlan, (*protectedPlanOwner).publish),
	})
	var readMigration, writeMigration http.Handler
	if cfg.MigrationApprovals != nil {
		readMigration = owner.handler(NativeJobMigrationApprovalReadPath, []string{installedJobPlanControllerURI}, jobMigrationExchangeLimit,
			map[string]planOperation{readNativeJobMigrationApproval: cfg.jobMigrationApprovalOperation(false)})
		writeMigration = owner.handler(NativeJobMigrationApprovalWritePath, []string{installedJobPlanAPIURI}, jobMigrationExchangeLimit,
			map[string]planOperation{writeNativeJobMigrationApproval: cfg.jobMigrationApprovalOperation(true)})
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.EscapedPath() {
		case ProtectedJobDeliveryPath:
			delivery.ServeHTTP(w, r)
		case NativeJobAdmissionPlanPath:
			admission.ServeHTTP(w, r)
		case NativeJobMigrationApprovalReadPath:
			if readMigration == nil {
				http.NotFound(w, r)
				return
			}
			readMigration.ServeHTTP(w, r)
		case NativeJobMigrationApprovalWritePath:
			if writeMigration == nil {
				http.NotFound(w, r)
				return
			}
			writeMigration.ServeHTTP(w, r)
		default:
			read.ServeHTTP(w, r)
		}
	}), publish, nil
}

func (cfg InstalledJobPlanOwnerConfig) operation(operation string,
	call func(*protectedPlanOwner, context.Context, json.RawMessage) (json.RawMessage, error),
) planOperation {
	return func(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
		selection, err := installedJobPlanSelection(operation, raw)
		if err != nil {
			return nil, jobledger.ErrDenied
		}
		bindings, err := cfg.resolveJobPlanScope(ctx, selection)
		if err != nil {
			return nil, err
		}
		owner := protectedPlanOwner{config: ProtectedPlanOwnerConfig{Scope: selection.Scope.ledgerScope(), ComponentID: selection.ComponentID,
			ControllerID: cfg.ControllerID, Definitions: bindings.Definitions, Material: bindings.Material,
			Renderer: bindings.Renderer, TrustedAdmission: bindings.TrustedAdmission,
			Plans: installedJobPlans{plans: cfg.Plans, identity: bindings.Identity}}}
		return call(&owner, ctx, raw)
	}
}

func (cfg InstalledJobPlanOwnerConfig) resolveJobPlanScope(ctx context.Context, selection protectedJobDeliverySelection) (InstalledJobPlanScope, error) {
	var empty InstalledJobPlanScope
	scope := selection.Scope.ledgerScope()
	address := scope.Address
	if !cfg.authorizesPlanScope(selection) {
		return empty, jobledger.ErrDenied
	}
	if ctx.Err() != nil {
		return empty, jobledger.ErrUnavailable
	}
	bindings, err := cfg.Resolve(ctx, InstalledJobPlanSelection{Scope: scope, ComponentID: selection.ComponentID})
	if err != nil {
		return empty, err
	}
	identity := bindings.Identity
	if ctx.Err() != nil || bindings.Definitions == nil || bindings.Material == nil || bindings.Renderer == nil ||
		identity.ClusterID != "iori-kind" || identity.AccountID != address.AccountID || identity.ApplicationID != address.ApplicationID ||
		!jwsv1.ValidJTI(string(identity.NamespaceUID)) || !jwsv1.ValidJTI(string(identity.ServiceAccountUID)) ||
		identity.NamespaceUID == identity.ServiceAccountUID {
		return empty, jobledger.ErrUnavailable
	}
	return bindings, nil
}

func (cfg InstalledJobPlanOwnerConfig) authorizesPlanScope(selection protectedJobDeliverySelection) bool {
	scope := selection.Scope.ledgerScope()
	address := scope.Address
	return selection.valid() && scope.InstallationID == "iori-mvp" && scope.OwnerID == "native-jobs" && scope.TargetID == "native-jobs" &&
		selection.ControllerID == cfg.ControllerID && ids.IsValid(address.AccountID, "acc") &&
		ids.IsValid(address.ProjectID, "prj") && address.AccountID != cfg.ControllerHomeAccountID
}

type installedJobPlans struct {
	plans    ProtectedJobPlanStore
	identity kubeobserve.ProfileIdentityQuery
}

func (p installedJobPlans) PutApprovedJobPlan(ctx context.Context, record workloadplans.ApprovedJobPlan) (workloadplans.ApprovedJobPlan, error) {
	if err := p.confirm(record); err != nil {
		return workloadplans.ApprovedJobPlan{}, err
	}
	return p.plans.PutApprovedJobPlan(ctx, record)
}

func (p installedJobPlans) FindApprovedJobPlan(ctx context.Context, selection workloadplans.JobPlanSelection) (*workloadplans.ApprovedJobPlan, error) {
	record, err := p.plans.FindApprovedJobPlan(ctx, selection)
	if err != nil || record == nil {
		return nil, err
	}
	if err := p.confirm(*record); err != nil {
		return nil, err
	}
	return record, nil
}

func (p installedJobPlans) confirm(record workloadplans.ApprovedJobPlan) error {
	identity, slot := p.identity, record.Plan.Slot
	if slot.ClusterID != identity.ClusterID || slot.Namespace != identity.AccountID || slot.NamespaceUID != string(identity.NamespaceUID) {
		return jobledger.ErrStale
	}
	profile, _, err := record.DecodeDeliveryProfile()
	if err != nil || profile.ServiceAccountUID != string(identity.ServiceAccountUID) || slices.ContainsFunc(profile.Bindings, func(binding statusevidence.Binding) bool {
		return binding.Kind == "database"
	}) {
		return jobledger.ErrDenied
	}
	return nil
}

func installedJobPlanSelection(operation string, raw json.RawMessage) (protectedJobDeliverySelection, error) {
	var plan planInput
	var template templateInput
	switch operation {
	case readProtectedJobDelivery:
		var selection protectedJobDeliverySelection
		if decodeExactPlanInput(raw, &selection) {
			return selection, nil
		}
	case readProtectedPlan:
		if decodeExactPlanInput(raw, &plan) {
			return installedJobRunSelection(plan.Gate.ledgerGate(), plan.Key.ledgerKey(), plan.DefinitionDigest)
		}
	case publishProtectedPlan:
		var input planPublication
		if decodeExactPlanInput(raw, &input) {
			plan = input.Plan
			return installedJobRunSelection(plan.Gate.ledgerGate(), plan.Key.ledgerKey(), plan.DefinitionDigest)
		}
	case verifyProtected:
		if decodeExactPlanInput(raw, &template) {
			return installedJobTemplateSelection(template)
		}
	case verifyTrusted, verifyActivated:
		var input struct {
			Template json.RawMessage `json:"template"`
			Policy   json.RawMessage `json:"policy"`
		}
		if decodeObject(raw, &input, "template", "policy") && decodeExactPlanInput(input.Template, &template) {
			return installedJobTemplateSelection(template)
		}
	}
	return protectedJobDeliverySelection{}, jobledger.ErrInvalid
}

func installedJobTemplateSelection(template templateInput) (protectedJobDeliverySelection, error) {
	ticket := template.Ticket
	gate := jobledger.Gate{Scope: ticket.Scope.ledgerScope(), Pair: jobledger.Pair(ticket.Pair), ControllerID: ticket.ControllerID, Open: true}
	return installedJobRunSelection(gate, ticket.Key.ledgerKey(), ticket.DefinitionDigest)
}

func installedJobRunSelection(gate jobledger.Gate, key jobledger.Key, definition string) (protectedJobDeliverySelection, error) {
	_, digest, _ := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "jobs", TargetID: "native-jobs"}})
	if !validRunIdentity(gate, key, definition) || gate.Pair.Generation != 1 || gate.Pair.TargetsDigest != digest {
		return protectedJobDeliverySelection{}, jobledger.ErrDenied
	}
	return makeDeliverySelection(gate.Scope, gate.ControllerID, key.ComponentID), nil
}

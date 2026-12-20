// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type currentJobDefinitionFunc func(context.Context, string) (controllertarget.JobPlanQuery, error)

func (f currentJobDefinitionFunc) ReadCurrentJobDefinition(ctx context.Context, component string) (controllertarget.JobPlanQuery, error) {
	return f(ctx, component)
}

func TestManagedNativeJobPolicyPreparesTheExactAcceptedBindings(t *testing.T) {
	f, fixture, _ := managedDeploymentACLFixture(t)
	config, pin := fixture.config, fixture.pin
	config.InstallationID = "iori-mvp"
	pin.ClusterID, pin.OwnerID, pin.TargetID, pin.ControllerID = "iori-kind", "native-jobs", "native-jobs", "sva0123456789abcdefg"
	pin.ServiceAccountID, pin.ClientID = "sva0123456789abcdefh", "soc0123456789abcdefg"
	config.WorkloadClients = map[string]string{"service_account:" + pin.ServiceAccountID: pin.ClientID}
	component := f.target.Current.Spec.Components[0]
	component.Kind, component.Replicas, component.RunKey = "job", nil, proto.String("run-one")
	normalized, err := spec.NormalizeV1(f.target.Current.Spec, spec.Version3)
	if err != nil {
		t.Fatal(err)
	}
	definition := normalized.ComponentFingerprints[pin.ComponentID]
	snapshot := &ioriv1.SpecSnapshot{NormalizationVersion: spec.Version3, Revision: 4, Spec: normalized.Spec, SpecDigest: normalized.Digest,
		ComponentFingerprints: []*ioriv1.ComponentFingerprint{{ComponentId: pin.ComponentID, Fingerprint: definition}}}
	scope := jobledger.Scope{InstallationID: config.InstallationID, OwnerID: pin.OwnerID, TargetID: pin.TargetID, Address: pin.Address}
	targets, digest, _ := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "jobs", TargetID: pin.TargetID}})
	query := controllertarget.JobPlanQuery{
		Gate:    jobledger.Gate{Scope: scope, Pair: jobledger.Pair{Generation: 1, Revision: 4, TargetsDigest: digest}, ControllerID: pin.ControllerID, Open: true},
		Key:     jobledger.Key{InstallationID: config.InstallationID, Address: pin.Address, ComponentID: pin.ComponentID, RunKey: component.GetRunKey()},
		Current: snapshot, ProtectedTargets: targets, DefinitionDigest: definition,
		Federation: &ioriv1.LiveWorkloadIdentity{ClusterId: pin.ClusterID, ServiceAccountId: pin.ServiceAccountID, ClientId: pin.ClientID,
			Audience: pin.VaultAudience, ExpiresAt: timestamppb.New(time.Now().Add(time.Minute))},
	}
	withdrawn := false
	definitions := currentJobDefinitionFunc(func(_ context.Context, component string) (controllertarget.JobPlanQuery, error) {
		if withdrawn || component != pin.ComponentID {
			return controllertarget.JobPlanQuery{}, jobledger.ErrDenied
		}
		return query, nil
	})
	render := deploymentrender.JobRendererConfig{Scope: scope, ClusterID: pin.ClusterID, ControllerID: pin.ControllerID, ComponentID: pin.ComponentID,
		NamespaceUID: pin.NamespaceUID, ServiceAccountUID: pin.ServiceAccountUID, PodCreator: kubeobserve.NativeJobPodCreator,
		CarrierImage: "registry.example/iori/launcher@" + journalTestDigest("b"), RuntimeClassName: "restricted",
		Labels: map[string]string{"app": "native"}, RunAsUser: 1000, RunAsGroup: 1000, ImageSource: f}
	plan := *f.delivery.Profile
	slot, err := NewManagedJobACLSlot(config, pin, f, definitions, f, render, plan.DirectDelivery.SubjectTokenAudience, nil)
	if err != nil {
		t.Fatal(err)
	}
	inventory, err := NewWorkloadInventory(nil, slot)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	current, err := slot.managedJob(ctx)
	if err != nil || current == nil || len(current.rules) != 2 || len(f.requests) != 1 || len(f.identities) != 2 {
		t.Fatalf("native Job binds accepted config and secret before there is a plan: %v", err)
	}
	plan.Scope, plan.Target, plan.ClusterID = current.placement, targets[0], pin.ClusterID
	plan.LaunchPlanDigest, plan.ACLDigest = current.scope.LaunchPlanDigest, ""
	plan.Bindings, plan.Render, err = deploymentrender.ResolveNativeBindings(pin.Address, pin.ComponentID, config.Endpoint, nil,
		&ioriv1.ControllerTarget{Current: snapshot}, nil, slot.deliveryScope(plan.Scope, ""))
	if err != nil {
		t.Fatal(err)
	}
	f.native.versioned = true
	backend := &workloadPolicyFixture{reconcileTestVault: f.native, name: workloadPolicyName(pin.ClientID)}
	writer, err := NewReconciler(config, f.journal, backend, inventory)
	if err != nil {
		t.Fatal(err)
	}
	verify := func() (WorkloadPlanPolicyEvidence, error) {
		return inventory.ReadManagedPlanPolicy(ctx, writer.reader, readTestPlanInventory, &plan)
	}
	if _, err := verify(); err == nil {
		t.Fatal("unapplied Job policy was accepted")
	}
	applied, err := writer.Reconcile(ctx, slot.key)
	if err != nil {
		t.Fatal(err)
	}
	if evidence, err := verify(); err != nil || !evidence.valid() || evidence.Applied != applied {
		t.Fatalf("exact applied Job policy was unavailable: %v", err)
	}
	key := plan.Render[0].Key
	plan.Render[0].Key = "substituted-key"
	if _, err := verify(); !errors.Is(err, ErrProjectionNotReady) {
		t.Fatalf("a different key in the same KV path was accepted: %v", err)
	}
	plan.Render[0].Key = key
	runKey := query.Key.RunKey
	f.afterIAM = func() { query.Key.RunKey = "changed-run" }
	if _, err := verify(); !errors.Is(err, ErrProjectionUnavailable) {
		t.Fatalf("a changed run kept the previous ACL: %v", err)
	}
	f.afterIAM, query.Key.RunKey = nil, runKey
	withdrawn = true
	if next, err := writer.Reconcile(ctx, slot.key); err != nil || next.Number != applied.Number+1 || f.native.policy != `{"path":{}}` {
		t.Fatalf("withdrawn Job retained its ordinary binding ACL: %v", err)
	}
}

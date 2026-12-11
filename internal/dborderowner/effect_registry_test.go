// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

func TestDatabaseOrderEffectRegistryPostgres(t *testing.T) {
	ctx := t.Context()
	owner, _, verifiers, wal, scope := effectFenceFixture(t)
	order := acceptEffectOrder(t, owner, scope, "verified", 100)
	owner.config.VerifyResources = func(_ context.Context, value ResourceAttestation, proof []byte) (bool, error) {
		return bytes.Equal(proof, fixtureProof("resource", value)), nil
	}
	owner.config.VerifyPublication = func(_ context.Context, value PublicationAttestation, proof []byte) (bool, error) {
		return bytes.Equal(proof, fixtureProof("publication", value)), nil
	}
	gate, err := OpenEffectFence(ctx, owner, verifiers)
	if err != nil {
		t.Fatal(err)
	}
	var checked int
	var closeOnVerify bool
	var receipts [5]AppliedEffect
	registry, err := NewEffectRegistry(gate, func(ctx context.Context, fact NativeEffectAttestation, proof []byte) (bool, error) {
		checked++
		expected := receipts
		if fact.Publication == (PublicationAttestation{}) {
			expected[4] = AppliedEffect{}
		}
		if fact.Effects != expected || fact.Resources.Resources.DatabaseUID != effectTestUID(111) {
			return false, nil
		}
		if closeOnVerify {
			if _, err := gate.Close(ctx, order, fixtureProof("close", order)); err != nil {
				return false, err
			}
		}
		return true, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	resources := Resources{ClusterID: owner.config.ClusterID, NamespaceUID: owner.config.NamespaceUID,
		DatabaseClusterUID: effectTestUID(110), DatabaseUID: effectTestUID(111), RuntimeRoleUID: effectTestUID(112)}
	observation := ResourceAttestation{Key: order.Key, AttemptID: order.AttemptID, Resources: resources}
	pin := func(fact ResourceAttestation) (Resources, error) {
		return registry.PinResources(ctx, fact.Key, fact.AttemptID, fact.Resources, fixtureProof("resource", fact))
	}
	if _, err := pin(observation); !errors.Is(err, ErrNotFound) || checked != 0 {
		t.Fatalf("accepted an order with no native dispatches: checked=%d error=%v", checked, err)
	}
	if _, err := gate.FreezePlan(ctx, order); err != nil {
		t.Fatal(err)
	}
	bindingPermit := effectPermit(order, CreateBinding, 130)
	bindingRequest := EffectRequest{Intent: bindingPermit.Intent, RequestID: bindingPermit.RequestID}
	if _, err := gate.Consume(ctx, bindingPermit, bindingRequest, fixtureProof("permit", bindingPermit)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("permitted binding before CNPG outcomes: %v", err)
	}
	resolve := func(index int, operation EffectOperation) {
		t.Helper()
		permit := effectPermit(order, operation, 120+index*2)
		request := EffectRequest{Intent: permit.Intent, RequestID: effectTestUID(121 + index*2)}
		dispatch, err := gate.Consume(ctx, permit, request, fixtureProof("permit", permit))
		if err != nil {
			t.Fatal(err)
		}
		outcome := EffectOutcome{Intent: permit.Intent, PermitID: permit.ID, RequestID: request.RequestID,
			Disposition: EffectApplied, NativeDigest: digest([]byte(operation))}
		resolution, err := gate.Resolve(ctx, outcome, fixtureProof("outcome", outcome))
		if err != nil {
			t.Fatal(err)
		}
		receipts[index] = AppliedEffect{Dispatch: dispatch, Resolution: resolution}
	}
	for index, operation := range [...]EffectOperation{CreateCluster, CreateDatabase, CreateMigrationRole, CreateRuntimeRole} {
		resolve(index, operation)
	}
	if _, err := gate.Consume(ctx, bindingPermit, bindingRequest, fixtureProof("permit", bindingPermit)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("permitted binding before independently pinned resources: %v", err)
	}
	wrongObservation := observation
	wrongObservation.Resources.DatabaseUID = effectTestUID(113)
	if _, err := pin(wrongObservation); !errors.Is(err, ErrDenied) {
		t.Fatalf("accepted a read-back contradicting the receipts: %v", err)
	}
	wal.unavailable.Store(true)
	if _, err := pin(observation); !errors.Is(err, ErrUnavailable) || checked != 1 {
		t.Fatalf("used an unconfirmed journal snapshot: checked=%d error=%v", checked, err)
	}
	wal.unavailable.Store(false)
	if pinned, err := pin(observation); err != nil || pinned != resources {
		t.Fatalf("failed to pin corroborated resources: %+v %v", pinned, err)
	}
	binding, err := registry.ExpectedBinding(order.Key)
	if err != nil {
		t.Fatal(err)
	}
	publication := PublicationAttestation{ResourceAttestation: observation, Binding: binding, Vault: owner.config.Vault}
	publish := func() (Publication, error) {
		return registry.Publish(ctx, order.Key, order.AttemptID, resources, binding, fixtureProof("publication", publication))
	}
	if _, err := publish(); !errors.Is(err, ErrNotFound) || checked != 2 {
		t.Fatalf("published before confirming the exact KV CREATE: checked=%d error=%v", checked, err)
	}
	resolve(4, CreateBinding)
	otherBindingPermit := effectPermit(order, CreateBinding, 132)
	otherBindingPermit.Intent.BindingPayloadDigest = digest([]byte("replacement credential body"))
	otherRequest := EffectRequest{Intent: otherBindingPermit.Intent, RequestID: otherBindingPermit.RequestID}
	if _, err := gate.Consume(ctx, otherBindingPermit, otherRequest, fixtureProof("permit", otherBindingPermit)); !errors.Is(err, ErrConflict) {
		t.Fatalf("permitted a second credential body for the same binding: %v", err)
	}
	closeOnVerify = true
	if _, err := publish(); !errors.Is(err, ErrDenied) {
		t.Fatalf("published after a concurrent closure: %v", err)
	}
	if snapshot, err := registry.Find(ctx, order.Key); err != nil || snapshot.Publication != nil {
		t.Fatalf("a closed order published a binding: %+v %v", snapshot, err)
	}
}

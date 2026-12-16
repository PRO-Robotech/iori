// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/nativeadmission"
	"github.com/PRO-Robotech/iori/internal/nativeupdate"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

func TestNativeUpdateRegistryRequiresExactScopeAndWALPreparation(t *testing.T) {
	registry, owner, actor, patch := nativeUpdateRegistryFixture()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	checks := 0
	offer := patch
	owner.verify = func(_ context.Context, dispatch context.Context, before workloadfence.ObjectState, compare func(workloadfence.Patch) error) error {
		checks++
		if dispatch != ctx || before != patch.Before {
			t.Fatal("owner lost the exact dispatch context or reserved state")
		}
		return compare(offer)
	}
	for _, change := range []func(*workloadfence.Patch, *kubeobserve.PreparedWorkloadCreateActor){
		func(p *workloadfence.Patch, _ *kubeobserve.PreparedWorkloadCreateActor) {
			p.Before.Object.UID = "other"
		},
		func(p *workloadfence.Patch, _ *kubeobserve.PreparedWorkloadCreateActor) {
			p.Before.Object.NamespaceUID = "other"
		},
		func(p *workloadfence.Patch, _ *kubeobserve.PreparedWorkloadCreateActor) {
			p.Before.Object.ClusterID = "other"
		},
		func(_ *workloadfence.Patch, a *kubeobserve.PreparedWorkloadCreateActor) { a.PodName = "other" },
		func(_ *workloadfence.Patch, a *kubeobserve.PreparedWorkloadCreateActor) { a.PodUID = "other" },
		func(_ *workloadfence.Patch, a *kubeobserve.PreparedWorkloadCreateActor) { a.Username = "other" },
	} {
		candidate, writer := patch, actor
		change(&candidate, &writer)
		if release, err := owner.begin(ctx, candidate, writer); release != nil || !errors.Is(err, workloadfence.ErrDenied) {
			t.Fatal("registered an effect with a foreign object or writer")
		}
	}
	key := owner.key
	if _, _, err := registry.resolve(t.Context(), key); !errors.Is(err, workloadfence.ErrUnavailable) {
		t.Fatalf("idle owner resolve = %v", err)
	}
	release, err := owner.begin(ctx, patch, actor)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if duplicate, err := owner.begin(ctx, patch, actor); duplicate != nil || !errors.Is(err, workloadfence.ErrConflict) {
		t.Fatal("a concurrent dispatch replaced the live registration")
	}
	for _, neighbor := range []nativeadmission.NativeUpdateKey{
		{Namespace: "acc22222222222222222", Name: key.Name, UID: key.UID},
		{Namespace: key.Namespace, Name: "ien-22222222222222222", UID: key.UID},
		{Namespace: key.Namespace, Name: key.Name, UID: "22112233-4455-4677-8899-aabbccddeeff"},
	} {
		if _, _, err := registry.resolve(t.Context(), neighbor); !errors.Is(err, workloadfence.ErrUnavailable) {
			t.Fatalf("neighbor resolve = %v", err)
		}
	}
	slot, authorize, err := registry.resolve(t.Context(), key)
	if err != nil || slot.Writer != actor || slot.Object != patch.Before.Object || slot.ServiceAccountUID != owner.slot.ServiceAccountUID ||
		slot.CreationMarker != owner.slot.CreationMarker || slot.FieldManager != kubeobserve.WorkloadUpdateFieldManager {
		t.Fatalf("did not resolve the installed dispatch: %v", err)
	}
	matches := 0
	match := func(workloadfence.Patch) error { matches++; return nil }
	wrongVersion := patch.Before
	wrongVersion.ResourceVersion = "other"
	if err := authorize(t.Context(), wrongVersion, match); !errors.Is(err, workloadfence.ErrStale) || checks != 0 {
		t.Fatalf("stale resourceVersion reached the owner: %v", err)
	}
	workload := *patch.Workload
	workload.Template = json.RawMessage(`{"spec":{"containers":[{"name":"other"}]}}`)
	offer.Workload = &workload
	if err := authorize(t.Context(), patch.Before, match); !errors.Is(err, workloadfence.ErrStale) || checks != 1 || matches != 0 {
		t.Fatalf("different WAL effect reached the matcher: %v", err)
	}
	offer = patch
	if err := authorize(t.Context(), patch.Before, match); err != nil || checks != 2 || matches != 1 {
		t.Fatalf("exact dispatch not verified: %v", err)
	}
}

func TestNativeUpdateRegistryRevokesWhilePreservingClientsAndRebind(t *testing.T) {
	registry, owner, actor, patch := nativeUpdateRegistryFixture()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	dispatchCtx, cancelDispatch := context.WithCancel(ctx)
	defer cancelDispatch()
	reading, finish, resourcesClosed := make(chan struct{}), make(chan struct{}), make(chan struct{})
	owner.release = func() { close(resourcesClosed) }
	owner.verify = func(ctx, _ context.Context, _ workloadfence.ObjectState, match func(workloadfence.Patch) error) error {
		if err := match(patch); err != nil {
			return err
		}
		close(reading)
		select {
		case <-finish:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	release, err := owner.begin(dispatchCtx, patch, actor)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	_, authorize, err := registry.resolve(ctx, owner.key)
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	match := func(workloadfence.Patch) error { return nil }
	go func() { result <- authorize(ctx, patch.Before, match) }()
	select {
	case <-reading:
	case <-ctx.Done():
		t.Fatal("owner verification did not start")
	}
	cancelDispatch()
	if _, _, err := registry.resolve(ctx, owner.key); !errors.Is(err, workloadfence.ErrUnavailable) {
		t.Fatalf("canceled dispatch remains available: %v", err)
	}
	owner.close()
	select {
	case <-resourcesClosed:
		t.Fatal("owner resources closed during an active read")
	default:
	}
	replacement := registry.newOwner(owner.slot)
	replacement.verify = func(_, _ context.Context, _ workloadfence.ObjectState, compare func(workloadfence.Patch) error) error {
		return compare(patch)
	}
	actor.CredentialID = "JTI=88112233-4455-4677-8899-aabbccddeeff"
	newRelease, err := replacement.begin(ctx, patch, actor)
	if err != nil {
		t.Fatal(err)
	}
	defer newRelease()
	// A stale release or owner close cannot remove the new dispatch.
	release()
	owner.close()
	slot, current, err := registry.resolve(ctx, owner.key)
	if err != nil || slot.Writer != actor || current(ctx, patch.Before, match) != nil {
		t.Fatalf("stale release affected replacement dispatch: %v", err)
	}
	close(finish)
	select {
	case err := <-result:
		if !errors.Is(err, workloadfence.ErrUnavailable) {
			t.Fatalf("closed owner authorization = %v", err)
		}
	case <-ctx.Done():
		t.Fatal("owner verification did not finish")
	}
	select {
	case <-resourcesClosed:
	default:
		t.Fatal("owner resources leaked after its last verification")
	}
	if err := authorize(ctx, patch.Before, match); !errors.Is(err, workloadfence.ErrUnavailable) {
		t.Fatalf("replaced dispatch returned %v", err)
	}
}

func nativeUpdateRegistryFixture() (*nativeUpdateRegistry, *nativeUpdateOwnerLease, kubeobserve.PreparedWorkloadCreateActor, workloadfence.Patch) {
	scope := installationKubernetesTokenScope{namespace: "prt-iori", serviceAccount: "iori-controller", podName: "iori-controller-1",
		podUID: "11112233-4455-4677-8899-aabbccddeeff"}
	registry := newNativeUpdateRegistry("cluster-1", scope)
	actor := kubeobserve.PreparedWorkloadCreateActor{Username: scope.writerUsername(), Namespace: scope.namespace, ServiceAccount: scope.serviceAccount,
		UID: "44112233-4455-4677-8899-aabbccddeeff", PodName: scope.podName, PodUID: scope.podUID,
		CredentialID: "JTI=55112233-4455-4677-8899-aabbccddeeff"}
	object := workloadfence.Object{ClusterID: "cluster-1", Namespace: "acc11111111111111111", NamespaceUID: "66112233-4455-4677-8899-aabbccddeeff",
		Name: "ien-11111111111111111", UID: "77112233-4455-4677-8899-aabbccddeeff"}
	owner := registry.newOwner(nativeupdate.Slot{Object: object, ApplicationID: "iap-11111111111111111",
		ServiceAccountUID: "99112233-4455-4677-8899-aabbccddeeff", CreationMarker: "sha256:" + strings.Repeat("c", 64), FieldManager: kubeobserve.WorkloadUpdateFieldManager})
	gate := "open-" + strings.Repeat("a", 64)
	patch := workloadfence.Patch{Before: workloadfence.ObjectState{Object: object, ResourceVersion: "17", Gate: gate, Command: "none"},
		Gate: gate, Command: "cmd-" + strings.Repeat("b", 64),
		Workload: &workloadfence.WorkloadChange{Replicas: 1, Template: json.RawMessage(`{"spec":{"containers":[{"name":"workload"}]}}`)}}
	return registry, owner, actor, patch
}

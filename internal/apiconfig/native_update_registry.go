// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"reflect"
	"sync"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/nativeadmission"
	"github.com/PRO-Robotech/iori/internal/nativeupdate"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

// A registry belongs to the same installed controller Pod as its admission
// listener. Registrations last only for the exact native PATCH attempt.
type nativeUpdateRegistry struct {
	clusterID  string
	tokenScope installationKubernetesTokenScope
	mu         sync.Mutex
	active     map[nativeadmission.NativeUpdateKey]*nativeUpdateDispatch
}

// The owner method and resources are set before the owner enters local
// control. The registry mutex protects publication, revocation and readers.
type nativeUpdateOwnerLease struct {
	registry *nativeUpdateRegistry
	key      nativeadmission.NativeUpdateKey
	slot     nativeupdate.Slot
	verify   func(context.Context, context.Context, workloadfence.ObjectState, func(workloadfence.Patch) error) error
	release  func()
	readers  int
	closed   bool
}

type nativeUpdateDispatch struct {
	owner *nativeUpdateOwnerLease
	ctx   context.Context
	patch workloadfence.Patch
	actor kubeobserve.PreparedWorkloadCreateActor
}

func newNativeUpdateRegistry(clusterID string, scope installationKubernetesTokenScope) *nativeUpdateRegistry {
	return &nativeUpdateRegistry{clusterID: clusterID, tokenScope: scope,
		active: make(map[nativeadmission.NativeUpdateKey]*nativeUpdateDispatch)}
}

func (r *nativeUpdateRegistry) newOwner(slot nativeupdate.Slot) *nativeUpdateOwnerLease {
	object := slot.Object
	key := nativeadmission.NativeUpdateKey{Namespace: object.Namespace, Name: object.Name, UID: object.UID}
	return &nativeUpdateOwnerLease{registry: r, key: key, slot: slot}
}

func (o *nativeUpdateOwnerLease) begin(ctx context.Context, patch workloadfence.Patch, actor kubeobserve.PreparedWorkloadCreateActor) (func(), error) {
	r := o.registry
	scope := r.tokenScope
	if patch.Before.Object != o.slot.Object || patch.Before.Object.ClusterID != r.clusterID ||
		actor.Username != scope.writerUsername() || actor.Namespace != scope.namespace || actor.ServiceAccount != scope.serviceAccount ||
		actor.PodName != scope.podName || actor.PodUID != scope.podUID {
		return nil, workloadfence.ErrDenied
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if o.closed || o.verify == nil || ctx.Err() != nil {
		return nil, workloadfence.ErrUnavailable
	}
	if r.active[o.key] != nil {
		return nil, workloadfence.ErrConflict
	}
	dispatch := &nativeUpdateDispatch{owner: o, ctx: ctx, patch: patch, actor: actor}
	r.active[o.key] = dispatch
	return func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.active[o.key] == dispatch {
			delete(r.active, o.key)
		}
	}, nil
}

func (r *nativeUpdateRegistry) resolve(ctx context.Context, key nativeadmission.NativeUpdateKey) (nativeupdate.Slot, nativeupdate.AuthorizePreparedUpdate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	dispatch := r.active[key]
	if dispatch == nil || dispatch.ctx.Err() != nil || ctx.Err() != nil {
		return nativeupdate.Slot{}, nil, workloadfence.ErrUnavailable
	}
	slot := dispatch.owner.slot
	slot.Writer = dispatch.actor
	return slot, dispatch.authorize, nil
}

func (d *nativeUpdateDispatch) authorize(ctx context.Context, before workloadfence.ObjectState, match func(workloadfence.Patch) error) error {
	if before != d.patch.Before {
		return workloadfence.ErrStale
	}
	o := d.owner
	r := o.registry
	r.mu.Lock()
	if r.active[o.key] != d || d.ctx.Err() != nil || ctx.Err() != nil {
		r.mu.Unlock()
		return workloadfence.ErrUnavailable
	}
	o.readers++
	r.mu.Unlock()
	defer o.finishRead()
	// Kubernetes is waiting for this read. It must fit both the webhook
	// request and the writer's outstanding dispatch budget.
	if deadline, ok := d.ctx.Deadline(); ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}
	err := o.verify(ctx, d.ctx, before, func(prepared workloadfence.Patch) error {
		if !reflect.DeepEqual(prepared, d.patch) {
			return workloadfence.ErrStale
		}
		return match(prepared)
	})
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.active[o.key] != d || d.ctx.Err() != nil || ctx.Err() != nil {
		return workloadfence.ErrUnavailable
	}
	return nil
}

func (o *nativeUpdateOwnerLease) close() {
	r := o.registry
	r.mu.Lock()
	o.closed = true
	if active := r.active[o.key]; active != nil && active.owner == o {
		delete(r.active, o.key)
	}
	closeResources := o.takeRelease()
	r.mu.Unlock()
	if closeResources != nil {
		closeResources()
	}
}

func (o *nativeUpdateOwnerLease) finishRead() {
	r := o.registry
	r.mu.Lock()
	o.readers--
	closeResources := o.takeRelease()
	r.mu.Unlock()
	if closeResources != nil {
		closeResources()
	}
}

// takeRelease is called under the registry lock. An already-admitted reader
// keeps the bound clients alive while the registration itself can be revoked.
func (o *nativeUpdateOwnerLease) takeRelease() func() {
	if !o.closed || o.readers != 0 {
		return nil
	}
	release := o.release
	o.release = nil
	return release
}

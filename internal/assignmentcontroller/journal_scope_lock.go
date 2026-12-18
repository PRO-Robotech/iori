// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"sync"
)

// journalScopeLocks serializes writers of the same durable record across an
// entire read, effect, and readback. Different record keys can make progress
// independently. The journal retains its exclusive process lock.
type journalScopeLocks struct {
	mu    sync.Mutex
	gates map[string]*journalScopeGate
}

type journalScopeGate struct {
	held chan struct{}
	refs int
}

func (locks *journalScopeLocks) acquire(ctx context.Context, key string) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	locks.mu.Lock()
	if locks.gates == nil {
		locks.gates = make(map[string]*journalScopeGate)
	}
	gate := locks.gates[key]
	if gate == nil {
		gate = &journalScopeGate{held: make(chan struct{}, 1)}
		locks.gates[key] = gate
	}
	gate.refs++
	locks.mu.Unlock()

	unref := func() {
		locks.mu.Lock()
		defer locks.mu.Unlock()
		gate.refs--
		if gate.refs == 0 {
			delete(locks.gates, key)
		}
	}
	select {
	case gate.held <- struct{}{}:
		release := func() {
			<-gate.held
			unref()
		}
		if err := ctx.Err(); err != nil {
			release()
			return nil, err
		}
		return release, nil
	case <-ctx.Done():
		unref()
		return nil, ctx.Err()
	}
}

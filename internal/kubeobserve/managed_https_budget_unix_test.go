//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"testing"
	"time"
)

func TestManagedHTTPSWriterBoundsEachAuthorizedDispatch(t *testing.T) {
	f, w := newManagedHTTPSWriterFixture(t)
	if w.reader.api.Timeout != w.config.Kubernetes.Timeout {
		t.Fatal("API timeout inherited the transaction budget")
	}
	original := w.reader.credentials
	used := map[context.Context]bool{}
	var last context.Context
	w.reader.credentials = func(ctx context.Context) (string, error) {
		if _, seen := used[ctx]; seen {
			t.Error("a later resource inherited a previous credential context")
		}
		used[ctx] = false
		last = ctx
		return original(ctx)
	}
	arm := w.config.BeginCreate
	w.config.BeginCreate = func(ctx context.Context, attempt ManagedHTTPSCreateAttempt) (func(), error) {
		deadline, ok := ctx.Deadline()
		if !ok || !deadline.Equal(attempt.DispatchBefore) || time.Until(deadline) > 15*time.Second || ctx != last || used[ctx] {
			t.Fatalf("dispatch %s has no independent bounded credential", attempt.Kind)
		}
		used[ctx] = true
		return arm(ctx, attempt)
	}
	if _, err := w.Provision(managedHTTPSFixtureVersion(1), f.fixture.uids.Issuer)(t.Context(), f.fixture.route, f.check); err != nil {
		t.Fatal(err)
	}
	armed := 0
	for ctx, dispatched := range used {
		if ctx.Err() == nil {
			t.Fatal("credential scope remained open")
		}
		if dispatched {
			armed++
		}
	}
	if armed != 6 || len(used) != 7 {
		t.Fatalf("expected one issuer read and six separately bounded creations, have %d/%d", armed, len(used))
	}
}

func TestManagedHTTPSWriterKeepsEarlierParentDeadline(t *testing.T) {
	f, w := newManagedHTTPSWriterFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	want, _ := ctx.Deadline()
	arm := w.config.BeginCreate
	seen := false
	w.config.BeginCreate = func(dispatch context.Context, attempt ManagedHTTPSCreateAttempt) (func(), error) {
		deadline, ok := dispatch.Deadline()
		if !ok || !deadline.Equal(want) || !deadline.Equal(attempt.DispatchBefore) {
			t.Error("dispatch outlived the parent proof")
		}
		seen = true
		finish, err := arm(dispatch, attempt)
		cancel()
		return finish, err
	}
	_, err := w.Provision(managedHTTPSFixtureVersion(1), f.fixture.uids.Issuer)(ctx, f.fixture.route, func(current context.Context) error {
		if current.Err() != nil {
			return current.Err()
		}
		return f.check(current)
	})
	if err == nil || !seen || len(f.events) != 0 {
		t.Fatalf("canceled before dispatch, got %v and %v", err, f.events)
	}
}

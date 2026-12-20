// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobeffectapi

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
)

func TestLocalControlBoundsOnlyStartByItsPreparedDeadline(t *testing.T) {
	cfg := testConfig(t)
	cfg.PeerURI = ""
	owner := &deadlineJobOwner{fakeOwner: &fakeOwner{}}
	local, err := NewLocalControl(cfg, owner)
	if err != nil {
		t.Fatal(err)
	}
	var deadline time.Time
	var checks int
	bound, err := local.WithStartDeadline(func(gate jobledger.Gate, key jobledger.Key, definition string) (time.Time, error) {
		checks++
		if gate != (jobledger.Gate{Scope: testScope, Pair: testPair, ControllerID: cfg.ControllerID, Open: true}) ||
			key != testKey || definition != testDigest {
			return time.Time{}, jobledger.ErrDenied
		}
		if deadline.IsZero() {
			return time.Time{}, jobledger.ErrDenied
		}
		return deadline, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	const key = `,"componentId":"once","runKey":"run_42"`
	start := scopedLocalJobRequest(t, local, packet("start", key+`,"definitionDigest":"`+testDigest+`"`))
	settle := scopedLocalJobRequest(t, local, packet("settle", key+`,"open":true`))
	if _, _, err := bound.PostStatus(t.Context(), start); !errors.Is(err, jobledger.ErrDenied) || owner.calls.Load() != 0 {
		t.Fatalf("unprepared Start reached the owner: %v", err)
	}
	deadline = time.Now().Add(time.Second)
	if _, _, err := bound.PostStatus(t.Context(), start); err != nil || !owner.startBy.Equal(deadline) || owner.calls.Load() != 1 {
		t.Fatalf("authorized Start did not carry its deadline: %v", err)
	}
	deadline = time.Now().Add(-time.Second)
	if _, _, err := bound.PostStatus(t.Context(), start); !errors.Is(err, jobledger.ErrStale) || owner.calls.Load() != 1 {
		t.Fatalf("expired Start reached the owner: %v", err)
	}
	if _, _, err := bound.PostStatus(t.Context(), settle); err != nil || owner.call.action != "settle" || checks != 3 {
		t.Fatalf("the expired start deadline affected settlement: %v", err)
	}
	if _, _, err := local.PostStatus(t.Context(), start); err != nil || owner.call.action != "start" || checks != 3 {
		t.Fatalf("ordinary Start inherited the migration guard: %v", err)
	}
}

func scopedLocalJobRequest(t *testing.T, l *LocalControl, request string) []byte {
	t.Helper()
	raw, err := ownercontrol.Wrap(l.handler.scope, json.RawMessage(request))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

type deadlineJobOwner struct {
	*fakeOwner
	startBy time.Time
}

func (o *deadlineJobOwner) Start(ctx context.Context, gate jobledger.Gate, key jobledger.Key, definition string) (jobledger.Entry, error) {
	o.startBy, _ = ctx.Deadline()
	return o.fakeOwner.Start(ctx, gate, key, definition)
}

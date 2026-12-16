// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadeffectapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadeffectapi"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

type timedOwner struct {
	*fakeOwner
	deadline time.Time
}

func (o *timedOwner) Execute(ctx context.Context, command workloadfence.WorkRequest) (workloadfence.Command, error) {
	o.deadline, _ = ctx.Deadline()
	return o.fakeOwner.Execute(ctx, command)
}

func TestEmbeddedPlanCommandHonorsCallerAndHasItsOwnBudget(t *testing.T) {
	cfg := config()
	cfg.PeerURI, cfg.Timeout, cfg.LocalPlanTimeout = "", 3*time.Second, 21*time.Second
	scope := ownercontrol.Scope{InstallationID: key.InstallationID, ControllerID: cfg.ControllerID,
		Address: fenceproof.Address(key.Address), Target: store.FenceTarget{Kind: "workloads", TargetID: key.TargetID}}
	owner := &timedOwner{fakeOwner: &fakeOwner{t: t}}
	bind := func(context.Context, workloadfence.Pair) (workloadeffectapi.Owner, workloadeffectapi.Previewer, func(), error) {
		return owner, owner, func() {}, nil
	}
	local, err := workloadeffectapi.NewLocal(cfg, key, bind)
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	fields := `,"pair":` + pairJSON + `,"componentId":"bound-component"`
	post := func(ctx context.Context, action, parts string) {
		t.Helper()
		raw, err := ownercontrol.Wrap(scope, json.RawMessage(packet(action, parts)))
		if err != nil {
			t.Fatal(err)
		}
		if _, status, err := local.PostStatus(ctx, raw); err != nil || status != http.StatusOK {
			t.Fatalf("%s: status %d, error %v", action, status, err)
		}
	}
	post(t.Context(), "read-slot", fields)
	command := fields + `,"commandId":"exact-1","changeDigest":"` + digest + `"`
	start := time.Now()
	post(t.Context(), "execute", command)
	if owner.deadline.Before(start.Add(cfg.LocalPlanTimeout)) || owner.deadline.After(time.Now().Add(cfg.LocalPlanTimeout)) {
		t.Fatal("local execution did not receive the complete plan budget")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	post(ctx, "execute", command)
	if deadline, _ := ctx.Deadline(); !owner.deadline.Equal(deadline) {
		t.Fatal("local plan extended the parent deadline")
	}
	for _, invalid := range []time.Duration{-1, 31 * time.Second} {
		cfg.LocalPlanTimeout = invalid
		if _, err := workloadeffectapi.NewLocal(cfg, key, bind); !errors.Is(err, workloadfence.ErrInvalid) {
			t.Fatal("accepted an invalid plan timeout")
		}
	}
}

func TestLocalControlBindsBeforeAnyWorkloadEffect(t *testing.T) {
	cfg := config()
	cfg.PeerURI = ""
	scope := ownercontrol.Scope{InstallationID: key.InstallationID, ControllerID: cfg.ControllerID,
		Address: fenceproof.Address(key.Address), Target: store.FenceTarget{Kind: "workloads", TargetID: key.TargetID}}
	owner := &fakeOwner{t: t}
	prepared, releases, attempts := false, 0, 0
	local, err := workloadeffectapi.NewLocal(cfg, key, func(_ context.Context, requested workloadfence.Pair) (workloadeffectapi.Owner, workloadeffectapi.Previewer, func(), error) {
		attempts++
		if requested != pair {
			t.Fatal("unexpected binding pair")
		}
		if !prepared {
			return nil, nil, nil, workloadfence.ErrUnavailable
		}
		return owner, owner, func() { releases++ }, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()

	post := func(s ownercontrol.Scope, action, fields string) {
		t.Helper()
		raw, err := ownercontrol.Wrap(s, json.RawMessage(packet(action, fields)))
		if err != nil {
			t.Fatal(err)
		}
		_, code, err := local.PostStatus(t.Context(), raw)
		if err != nil || code != http.StatusOK {
			t.Fatalf("local %s = %d, %v", action, code, err)
		}
	}
	deny := func(s ownercontrol.Scope, action, fields string, want error) {
		t.Helper()
		raw, err := ownercontrol.Wrap(s, json.RawMessage(packet(action, fields)))
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := local.PostStatus(t.Context(), raw); !errors.Is(err, want) {
			t.Fatalf("local %s before authority = %v, want %v", action, err, want)
		}
	}
	read := `,"pair":` + pairJSON + `,"componentId":"bound-component"`
	prepare := `,"pair":` + pairJSON + `,"expectedSequence":"0"`
	wrong := scope
	wrong.Address.AccountID = "other-account"
	deny(wrong, "read-slot", read, ownercontrol.ErrScope)
	deny(scope, "read-slot", strings.Replace(read, "bound-component", "other-component", 1), workloadfence.ErrDenied)
	deny(scope, "prepare", prepare, workloadfence.ErrUnavailable)
	if attempts != 0 {
		t.Fatal("a mismatched peer scope or effect action initialized the owner")
	}
	deny(scope, "read-slot", read, workloadfence.ErrUnavailable)
	deny(scope, "prepare", prepare, workloadfence.ErrUnavailable)
	prepared = true
	post(scope, "read-slot", read)
	post(scope, "read-slot", read)
	post(scope, "prepare", prepare)
	if attempts != 2 || strings.Join(owner.calls, " ") != "read-slot read-slot prepare" {
		t.Fatalf("owner attempts=%d, operations=%v", attempts, owner.calls)
	}
	local.Close()
	deny(scope, "prepare", prepare, workloadfence.ErrUnavailable)
	if releases != 1 {
		t.Fatalf("released owners = %d", releases)
	}
}

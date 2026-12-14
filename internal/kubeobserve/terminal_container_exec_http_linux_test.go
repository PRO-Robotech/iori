// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"crypto/tls"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

type terminalContainerExecHistoryFunc func(context.Context, ManifestBirthKey) (TerminalContainerExec, error)

func (f terminalContainerExecHistoryFunc) ReadTerminalContainerExec(ctx context.Context, key ManifestBirthKey) (TerminalContainerExec, error) {
	return f(ctx, key)
}

func TestTerminalContainerExecReadbackUsesItsOwnRequestAndPeer(t *testing.T) {
	proof := newTerminalContainerExecFact(newManifestFixture().birth)
	key := proof.Birth.Key
	var calls atomic.Int32
	history := terminalContainerExecHistoryFunc(func(_ context.Context, _ ManifestBirthKey) (TerminalContainerExec, error) {
		calls.Add(1)
		return proof, nil
	})
	handler, err := NewTerminalContainerExecHandler(key.Scope, containerExecTestReader, maxTimeout, history)
	if err != nil {
		t.Fatal(err)
	}
	config, wrongReader := containerExecTestServer(t, handler)
	client, err := NewTerminalContainerExecClient(key.Scope, config)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := client.ReadTerminalContainerExec(t.Context(), key); err != nil || got != proof || calls.Load() != 1 {
		t.Fatalf("terminal exec readback = %+v, %v, reads %d", got, err, calls.Load())
	}
	if _, err := readContainerExecTest(t, config, key); err == nil || calls.Load() != 1 {
		t.Fatalf("live path reached terminal history: %v, calls %d", err, calls.Load())
	}

	for _, mutate := range []func(*ownerhttp.Config){
		func(c *ownerhttp.Config) { c.ClientCertificate = wrongReader },
		func(c *ownerhttp.Config) { c.PeerURI = "spiffe://test/other-authority" },
	} {
		wrong := config
		mutate(&wrong)
		client, err := NewTerminalContainerExecClient(key.Scope, wrong)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.ReadTerminalContainerExec(t.Context(), key); !errors.Is(err, ErrRuntimeUnavailable) || calls.Load() != 1 {
			t.Fatalf("wrong peer reached history: %v, reads %d", err, calls.Load())
		}
	}

	wrongEpoch := key
	wrongEpoch.Scope.RuntimeEpoch = "retired"
	client, err = NewTerminalContainerExecClient(wrongEpoch.Scope, config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReadTerminalContainerExec(t.Context(), wrongEpoch); !errors.Is(err, ErrRuntimeUnavailable) || calls.Load() != 1 {
		t.Fatalf("retired epoch reached history: %v, reads %d", err, calls.Load())
	}

	config.Path = TerminalContainerExecPath
	config.MinTLSVersion = tls.VersionTLS13
	config.RequestLimit, config.ResponseLimit = maxBirthMessage, maxBirthMessage
	rawClient, err := ownerhttp.New(config)
	if err != nil {
		t.Fatal(err)
	}
	for _, request := range []any{
		manifestBirthRequest{Version: 1, RequestID: uuid.NewString(), Key: key},
		terminalContainerExecRequest{Version: 1, Kind: "live-container-exec", RequestID: uuid.NewString(), Key: key},
	} {
		raw, err := encodeBirthJournalRecord(request)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rawClient.Post(t.Context(), raw); err == nil || calls.Load() != 1 {
			t.Fatalf("wrong request schema reached history: %v, reads %d", err, calls.Load())
		}
	}
}

func TestTerminalContainerExecReadbackRejectsWrongAttemptAndIncompleteProof(t *testing.T) {
	fact := newTerminalContainerExecFact(newManifestFixture().birth)
	key := fact.Birth.Key
	for _, tc := range []struct {
		name   string
		mutate func(*TerminalContainerExec)
	}{
		{"attempt", func(p *TerminalContainerExec) { p.Birth.Key.Attempt++; p.Exec.Key.Attempt++ }},
		{"epoch", func(p *TerminalContainerExec) { p.Birth.Key.Scope.RuntimeEpoch = "retired"; p.Exec.Key = p.Birth.Key }},
		{"launcher", func(p *TerminalContainerExec) { p.LauncherEvent = ContainerExecEvent{} }},
		{"application", func(p *TerminalContainerExec) { p.ApplicationEvent = ContainerExecEvent{} }},
		{"wrong event PID", func(p *TerminalContainerExec) { p.ApplicationEvent.HostPID++ }},
		{"wrong event birth", func(p *TerminalContainerExec) { p.ApplicationEvent.ProcessStartBootNS++ }},
		{"nonterminal", func(p *TerminalContainerExec) { p.ExitObservedBootNS = 0 }},
		{"missing Prepare metadata", func(p *TerminalContainerExec) { p.Prepare = ContainerPrepareObservation{} }},
		{"Prepare receipt missing", func(p *TerminalContainerExec) { p.Prepare.Marker.ReceiptDigest = "" }},
		{"Prepare different Pod", func(p *TerminalContainerExec) { p.Prepare.Marker.Pod.PodUID = "77777777-aabb-4ccc-9ddd-eeeeeeeeeeee" }},
		{"Prepare uses launcher mount", func(p *TerminalContainerExec) { p.Prepare.MountID = p.LauncherEvent.MountID }},
		{"Prepare after launch", func(p *TerminalContainerExec) { p.Prepare.ObservedBootNS = p.Exec.ApplicationExecBootNS }},
		{"exit before application", func(p *TerminalContainerExec) { p.ExitObservedBootNS = p.Exec.LauncherExecBootNS }},
		{"writable mount", func(p *TerminalContainerExec) { p.ApplicationEvent.MountFlags = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			proof := fact
			tc.mutate(&proof)
			history := terminalContainerExecHistoryFunc(func(context.Context, ManifestBirthKey) (TerminalContainerExec, error) {
				return proof, nil
			})
			handler, err := NewTerminalContainerExecHandler(key.Scope, containerExecTestReader, maxTimeout, history)
			if err != nil {
				t.Fatal(err)
			}
			config, _ := containerExecTestServer(t, handler)
			client, err := NewTerminalContainerExecClient(key.Scope, config)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := client.ReadTerminalContainerExec(t.Context(), key); !errors.Is(err, ErrRuntimeUnavailable) || got != (TerminalContainerExec{}) {
				t.Fatalf("invalid terminal readback = %+v, %v", got, err)
			}
		})
	}
}

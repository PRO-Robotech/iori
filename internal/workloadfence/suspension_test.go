// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfence

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/store"
)

func TestObserveSuspensionPinsCommittedZeroAndOpenJournalHead(t *testing.T) {
	address := store.Address{AccountID: "acc0123456789abcdefg", ProjectID: "project",
		ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-0123456789abcdefg"}
	key := Key{InstallationID: "fixture", OwnerID: "slot", TargetID: "slot", Address: address}
	obj := Object{ClusterID: "cluster", Namespace: address.AccountID, NamespaceUID: "ns-uid", Name: address.EnvironmentID, UID: "dep-uid"}
	basis := Pair{Generation: 1, Revision: 3, TargetsDigest: "sha256:" + strings.Repeat("a", 64)}
	now := time.Now()
	for _, tc := range []struct {
		name       string
		replicas   int32
		advance    bool
		older      bool
		verifyErr  error
		wantVerify bool
		drained    bool
	}{
		{name: "open exact zero command", wantVerify: true, drained: true},
		{name: "running command", replicas: 2},
		{name: "zero command from an older revision", older: true},
		{name: "new head while reading native workload", wantVerify: true, advance: true},
		{name: "active Pods", wantVerify: true, verifyErr: ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const controller, component = "controller", "worker"
			pair := basis
			if tc.older {
				pair.Revision--
			}
			change, digest, err := NormalizeChange(WorkloadChange{Replicas: tc.replicas, Template: []byte(`{"spec":{"containers":[]}}`)})
			if err != nil {
				t.Fatal(err)
			}
			request := WorkRequest{ID: "write", ControllerIdentity: controller, ComponentID: component, Pair: pair, ChangeDigest: digest}
			marker := commandMarker(key, request, nil)
			before := ObjectState{Object: obj, Gate: "gate-open", Command: "none", ResourceVersion: "1"}
			after := ObjectState{Object: obj, Gate: before.Gate, Command: marker, ResourceVersion: "2"}
			fence := Fence{Key: key, Object: obj, Pair: basis, ControllerIdentity: controller, LastCommand: marker, Gate: before.Gate,
				State: Open, Sequence: 7, InstalledAt: now.Add(-time.Minute), BarrierExpiresAt: now,
				BarrierDigest: basis.TargetsDigest, BaseAdmission: &BaseAdmission{Key: key, Pair: basis, ControllerIdentity: controller}}
			command := Command{ID: request.ID, ControllerIdentity: controller, ComponentID: component,
				Pair: pair, ChangeDigest: digest, Patch: Patch{Before: before, Gate: before.Gate, Command: marker, Workload: &change},
				State: Committed, Outcome: &after}
			journal := &routedTestJournal{head: &fence, commands: map[string]*Command{request.ID: &command}}
			reader, err := NewInstallationOpenFenceReader(key.InstallationID, key.TargetID, controller,
				obj.ClusterID, "acc1123456789abcdefg", journal, func(context.Context, Key, Object) (ObjectState, error) {
					return ObjectState{}, ErrUnavailable
				})
			if err != nil {
				t.Fatal(err)
			}
			called := false
			measured, err := reader.ObserveSuspension(t.Context(), address, basis, component,
				func(_ context.Context, observedKey Key, state ObjectState, template []byte) error {
					called = true
					if observedKey != key || state.Object != obj || state.Gate != fence.Gate || state.Command != marker ||
						!bytes.Equal(template, change.Template) {
						t.Errorf("readback received different command: %+v, %s", state, template)
					}
					if tc.advance {
						changed := fence
						changed.Sequence++
						journal.head = &changed
					}
					return tc.verifyErr
				})
			if called != tc.wantVerify || (!measured.IsZero()) != tc.drained || (err == nil) != tc.drained {
				t.Fatalf("verified=%t, measured=%s, err=%v", called, measured, err)
			}
		})
	}
}

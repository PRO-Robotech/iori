// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ownercontrol

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestScopedEnvelopeRequiresExactShapeAndPreservesOperationBytes(t *testing.T) {
	scope := Scope{InstallationID: "install", ControllerID: "controller",
		Address: fenceproof.Address{AccountID: "account", ProjectID: "project",
			ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"},
		Target: store.FenceTarget{Kind: "jobs", TargetID: "slot"}}
	const inner = `{"version":1.0,"action":"close","action":"settle"}`
	raw, err := Wrap(scope, json.RawMessage(inner))
	if err != nil {
		t.Fatal(err)
	}
	// The envelope must not normalize or otherwise repair invalid inner wire
	// input. Only the owner-specific operation decoder decides whether it is valid.
	payload, err := Unwrap(raw, scope)
	if err != nil || string(payload) != inner {
		t.Fatalf("payload = %s, error = %v", payload, err)
	}
	for _, tc := range []struct{ old, new string }{
		{`"version":2`, `"version":1`},
		{`"version":2`, `"version":2.0`},
		{`"version":2`, `"version":2,"version":2`},
		{`"scope":`, `"Scope":`},
		{`"scope":`, `"unknown":false,"scope":`},
		{`"installationId":"install"`, `"installationId":"install","installationId":"install"`},
		{`"environmentId":"ien-00000000000000001"`, `"EnvironmentId":"ien-00000000000000001"`},
		{`"targetId":"slot"`, `"targetId":null`},
		{`"targetId":"slot"`, `"targetId":"slot","ownerId":"unexpected"`},
		{`"payload":` + inner, `"payload":null`},
	} {
		mutated := strings.Replace(string(raw), tc.old, tc.new, 1)
		if _, err := Unwrap([]byte(mutated), scope); !errors.Is(err, ErrInvalid) {
			t.Errorf("invalid envelope %s: error = %v", mutated, err)
		}
	}
	for _, value := range []Scope{
		{InstallationID: "other", ControllerID: scope.ControllerID, Address: scope.Address, Target: scope.Target},
		{InstallationID: scope.InstallationID, ControllerID: "other", Address: scope.Address, Target: scope.Target},
		{InstallationID: scope.InstallationID, ControllerID: scope.ControllerID, Address: scope.Address,
			Target: store.FenceTarget{Kind: "routes", TargetID: scope.Target.TargetID}},
	} {
		if _, err := Unwrap(raw, value); !errors.Is(err, ErrScope) {
			t.Errorf("crossed scope = %+v, error = %v", value, err)
		}
	}
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeeffectapi

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestInitialPoolResolutionRequiresScopedExactIntent(t *testing.T) {
	command := routeledger.VerifiedPoolCommand{CommandID: "original-attempt", ExpectedEdgeVersion: 1,
		Selection: routeledger.PoolSelection{ObservedAt: testTime, InstanceIDs: []string{"pod-a", "pod-b"}}}
	intent, err := routeledger.VerifiedPoolIntentDigest(testScope, testFence, command)
	if err != nil {
		t.Fatal(err)
	}
	const fields = `,"expectedEdgeVersion":"1","commandId":"original-attempt","observedAt":` + testObservation + `,"instanceIds":["pod-a","pod-b"]`
	scope := ownercontrol.Scope{InstallationID: testScope.InstallationID, ControllerID: testFence.ControllerID,
		Address: fenceproof.Address(testScope.Address), Target: store.FenceTarget{Kind: "routes", TargetID: testScope.TargetID}}
	peer := testTLS(t, testPeer)
	owner := &poolResolutionStub{rolloutStub: newRolloutStub()}
	handler := rolloutHandler(t, owner, true)
	owner.result = routeledger.PoolResolution{State: routeledger.PoolExpiredUnapplied, CommandID: command.CommandID,
		IntentDigest: intent, ExpiredAt: testTime.Add(routeledger.PoolObservationLifetime)}
	for _, test := range []struct {
		name, extra string
		scoped      bool
		status      int
	}{
		{"legacy path", `,"intentDigest":"` + intent + `"`, false, http.StatusBadRequest},
		{"missing intent", "", true, http.StatusBadRequest},
		{"foreign intent", `,"intentDigest":"` + testDigest + `"`, true, http.StatusConflict},
		{"exact negative receipt", `,"intentDigest":"` + intent + `"`, true, http.StatusOK},
	} {
		t.Run(test.name, func(t *testing.T) {
			owner.calls = nil
			body := packet(resolvePublishPool, fields+test.extra)
			var mutate func(*http.Request)
			if test.scoped {
				wrapped, err := ownercontrol.Wrap(scope, json.RawMessage(body))
				if err != nil {
					t.Fatal(err)
				}
				body = string(wrapped)
				mutate = func(r *http.Request) { r.URL.Path = ownercontrol.Path }
			}
			w := post(handler, peer, body, mutate)
			if w.Code != test.status || (test.status != http.StatusOK && len(owner.calls) != 0) {
				t.Fatalf("resolution = %d %s, want %d, calls=%+v", w.Code, w.Body, test.status, owner.calls)
			}
			if test.status != http.StatusOK {
				return
			}
			payload, err := ownercontrol.Unwrap(w.Body.Bytes(), scope)
			var reply response
			if err != nil || json.Unmarshal(payload, &reply) != nil || reply.Resolution == nil ||
				reply.Resolution.State != routeledger.PoolExpiredUnapplied || reply.Resolution.CommandID != command.CommandID ||
				reply.Resolution.IntentDigest != intent || reply.Resolution.ExpiredAt != owner.result.ExpiredAt.Format(timeLayout) ||
				reply.Resolution.EdgeVersion != 0 || len(owner.calls) != 1 || owner.calls[0].fence != testFence {
				t.Fatalf("did not return the exact typed negative receipt: %s (%v)", w.Body, err)
			}
		})
	}
}

type poolResolutionStub struct {
	*rolloutStub
	result routeledger.PoolResolution
}

func (s *poolResolutionStub) ResolveInitialPool(_ context.Context, fence routeledger.Fence, _ routeledger.VerifiedPoolCommand, _ string) (routeledger.PoolResolution, error) {
	s.calls = append(s.calls, rolloutCall{action: resolvePublishPool, fence: fence})
	return s.result, nil
}

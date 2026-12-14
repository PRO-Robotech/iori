// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeeffectapi

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestResolvePriorPublishPoolBindsBothFencesAndScope(t *testing.T) {
	prior := routeledger.Fence{Generation: 6, Revision: 10, ControllerID: "controller-6", TargetsDigest: "sha256:" + strings.Repeat("b", 64)}
	command := routeledger.VerifiedPoolCommand{CommandID: "prior-pool-attempt", ExpectedEdgeVersion: 9,
		Selection: routeledger.PoolSelection{ObservedAt: testTime, InstanceIDs: []string{"pod-b"}}}
	intent, err := routeledger.VerifiedPoolIntentDigest(testScope, prior, command)
	if err != nil {
		t.Fatal(err)
	}
	const pool = `,"expectedEdgeVersion":"9","commandId":"prior-pool-attempt","observedAt":` + testObservation + `,"instanceIds":["pod-b"]`
	priorWire := `,"priorFence":{"pair":{"assignmentGeneration":"6","specRevision":"10","protectedTargetsDigest":"` +
		prior.TargetsDigest + `"},"controllerId":"controller-6"}`
	digest := `,"intentDigest":"` + intent + `"`
	scope := ownercontrol.Scope{InstallationID: testScope.InstallationID, ControllerID: testFence.ControllerID,
		Address: fenceproof.Address(testScope.Address), Target: store.FenceTarget{Kind: "routes", TargetID: testScope.TargetID}}
	foreign := scope
	foreign.Address.EnvironmentID = "ien-00000000000000001"
	owner := &priorPoolResolutionStub{poolResolutionStub: &poolResolutionStub{rolloutStub: newRolloutStub(),
		result: routeledger.PoolResolution{State: routeledger.PoolFencedUnapplied, CommandID: command.CommandID, IntentDigest: intent}}}
	handler := rolloutHandler(t, owner, true)
	peer := testTLS(t, testPeer)
	for _, test := range []struct {
		name, extra string
		scope       ownercontrol.Scope
		status      int
	}{
		{"legacy path", pool + priorWire + digest, ownercontrol.Scope{}, http.StatusBadRequest},
		{"foreign environment", pool + priorWire + digest, foreign, http.StatusForbidden},
		{"omitted historical fence", pool + digest, scope, http.StatusBadRequest},
		{"duplicate historical controller", pool + strings.Replace(priorWire, `"controllerId":"controller-6"`, `"controllerId":"controller-6","controllerId":"someone-else"`, 1) + digest, scope, http.StatusBadRequest},
		{"noncanonical prior version", pool + strings.Replace(priorWire, `"specRevision":"10"`, `"specRevision":"010"`, 1) + digest, scope, http.StatusBadRequest},
		{"different historical controller", pool + strings.Replace(priorWire, `"controller-6"`, `"other-controller"`, 1) + digest, scope, http.StatusConflict},
		{"changed expected edge", strings.Replace(pool, `"expectedEdgeVersion":"9"`, `"expectedEdgeVersion":"10"`, 1) + priorWire + digest, scope, http.StatusConflict},
		{"nonmatching digest", pool + priorWire + `,"intentDigest":"` + testDigest + `"`, scope, http.StatusConflict},
		{"exact historical request", pool + priorWire + digest, scope, http.StatusOK},
	} {
		t.Run(test.name, func(t *testing.T) {
			owner.calls = nil
			body := packet(resolvePriorPublishPool, test.extra)
			var mutate func(*http.Request)
			if test.scope != (ownercontrol.Scope{}) {
				wrapped, err := ownercontrol.Wrap(test.scope, json.RawMessage(body))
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
			expected := `{"version":1,"action":"resolve-prior-publish-pool","resolution":{"state":"fenced-unapplied","commandId":"prior-pool-attempt","intentDigest":"` + intent + `"}}`
			if err != nil || !equalJSON(string(payload), expected) || len(owner.calls) != 1 || owner.calls[0].action != resolvePriorPublishPool ||
				owner.calls[0].fence != testFence || owner.prior != prior || !reflect.DeepEqual(owner.command, command) || owner.intent != intent {
				t.Fatalf("request or exact negative response changed: %s, %v", payload, err)
			}
		})
	}
}

func TestResolvePriorPublishPoolChecksHistoricalReceiptShape(t *testing.T) {
	prior := testFence
	prior.Revision--
	command := routeledger.VerifiedPoolCommand{CommandID: "prior-pool-shape", ExpectedEdgeVersion: 9,
		Selection: routeledger.PoolSelection{ObservedAt: testTime, InstanceIDs: []string{"pod-b"}}}
	intent, err := routeledger.VerifiedPoolIntentDigest(testScope, prior, command)
	if err != nil {
		t.Fatal(err)
	}
	fields := `,"expectedEdgeVersion":"9","commandId":"prior-pool-shape","observedAt":` + testObservation +
		`,"instanceIds":["pod-b"],"intentDigest":"` + intent + `","priorFence":{"pair":{"assignmentGeneration":"7","specRevision":"10","protectedTargetsDigest":"` +
		testDigest + `"},"controllerId":"controller-7"}`
	scope := ownercontrol.Scope{InstallationID: testScope.InstallationID, ControllerID: testFence.ControllerID,
		Address: fenceproof.Address(testScope.Address), Target: store.FenceTarget{Kind: "routes", TargetID: testScope.TargetID}}
	body, err := ownercontrol.Wrap(scope, json.RawMessage(packet(resolvePriorPublishPool, fields)))
	if err != nil {
		t.Fatal(err)
	}
	owner := &priorPoolResolutionStub{poolResolutionStub: &poolResolutionStub{rolloutStub: newRolloutStub()}}
	handler := rolloutHandler(t, owner, true)
	peer := testTLS(t, testPeer)
	setPath := func(r *http.Request) { r.URL.Path = ownercontrol.Path }
	for _, test := range []struct {
		name   string
		mutate func(*routeledger.PoolResolution)
		status int
	}{
		{"real applied edge", func(r *routeledger.PoolResolution) { r.State, r.EdgeVersion = routeledger.PoolApplied, 10 }, http.StatusOK},
		{"live edge substituted for receipt", func(r *routeledger.PoolResolution) { r.State, r.EdgeVersion = routeledger.PoolApplied, 11 }, http.StatusServiceUnavailable},
		{"real expiry timestamp", func(r *routeledger.PoolResolution) {
			r.State, r.ExpiredAt = routeledger.PoolExpiredUnapplied, testTime.Add(routeledger.PoolObservationLifetime)
		}, http.StatusOK},
		{"forged expiry for fenced absence", func(r *routeledger.PoolResolution) { r.ExpiredAt = testTime.Add(routeledger.PoolObservationLifetime) }, http.StatusServiceUnavailable},
		{"receipt for different command", func(r *routeledger.PoolResolution) { r.CommandID = "other-command" }, http.StatusServiceUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			owner.result = routeledger.PoolResolution{State: routeledger.PoolFencedUnapplied, CommandID: command.CommandID, IntentDigest: intent}
			test.mutate(&owner.result)
			w := post(handler, peer, string(body), setPath)
			if w.Code != test.status {
				t.Fatalf("receipt = %d %s, want %d", w.Code, w.Body, test.status)
			}
		})
	}
}

type priorPoolResolutionStub struct {
	*poolResolutionStub
	prior   routeledger.Fence
	command routeledger.VerifiedPoolCommand
	intent  string
}

func (s *priorPoolResolutionStub) ResolvePriorPoolPublication(_ context.Context, fence, prior routeledger.Fence,
	command routeledger.VerifiedPoolCommand, intent string,
) (routeledger.PoolResolution, error) {
	s.calls = append(s.calls, rolloutCall{action: resolvePriorPublishPool, fence: fence})
	s.prior, s.command, s.intent = prior, command, intent
	return s.result, nil
}

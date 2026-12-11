// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
)

type assignmentPlannerRequest struct {
	Version     int                    `json:"version"`
	RequestID   string                 `json:"requestId"`
	Scope       assignmentPlannerScope `json:"scope"`
	State       assignmentPlannerState `json:"state"`
	StateDigest string                 `json:"stateDigest"`
}

type assignmentPlannerScope struct {
	InstallationID string `json:"installationId"`
	Address        struct {
		AccountID     string `json:"accountId"`
		ProjectID     string `json:"projectId"`
		ApplicationID string `json:"applicationId"`
		EnvironmentID string `json:"environmentId"`
	} `json:"address"`
	ControllerSubjectID string `json:"controllerSubjectId"`
	Generation          string `json:"generation"`
	SpecRevision        string `json:"specRevision"`
	PinnedTargetsDigest string `json:"pinnedTargetsDigest,omitempty"`
}

type assignmentPlannerState struct {
	Desired *struct {
		Digest     string `json:"digest"`
		Components []struct {
			ComponentID string `json:"componentId"`
			Kind        string `json:"kind"`
			Route       *struct {
				ID      string `json:"id"`
				Version string `json:"version"`
			} `json:"route,omitempty"`
			RunKey string `json:"runKey,omitempty"`
		} `json:"components"`
	} `json:"desired,omitempty"`
	Latest           *assignmentPlannerRecord `json:"latest,omitempty"`
	Active           *assignmentPlannerRecord `json:"active,omitempty"`
	RouteRetirements []struct {
		RouteID           string `json:"routeId"`
		RouteVersion      string `json:"routeVersion"`
		RemovedAtRevision string `json:"removedAtRevision"`
	} `json:"routeRetirements"`
}

type assignmentPlannerRecord struct {
	Generation          string              `json:"generation"`
	ControllerSubjectID string              `json:"controllerSubjectId"`
	Targets             []store.FenceTarget `json:"targets"`
	TargetsDigest       string              `json:"targetsDigest"`
}

type assignmentPlannerFixture struct {
	client       *effectreadback.AssignmentPlanner
	wrongDigest  atomic.Bool
	lastMutation atomic.Pointer[assignmentPlannerRequest]
}

func newAssignmentPlannerFixture(t *testing.T, authorities *assignmentAuthorities) *assignmentPlannerFixture {
	t.Helper()
	fixture := new(assignmentPlannerFixture)
	const peer = "spiffe://fixture.iori/owners/assignment-planner"
	server, roots, certificate := serveD6MTLSOwner(t, peer, "spiffe://fixture.iori/services/iori-assignment-planner",
		func(w http.ResponseWriter, r *http.Request) { fixture.serve(t, w, r, authorities) })
	catalogue := []store.FenceTarget{
		{Kind: "routes", TargetID: fixtureRouteA}, {Kind: "routes", TargetID: fixtureRouteB},
		{Kind: "workloads", TargetID: "fixture-owner-a"}, {Kind: "workloads", TargetID: "fixture-owner-b"},
	}
	var err error
	fixture.client, err = effectreadback.NewAssignmentPlanner(fenceAudience, ownerhttp.Config{
		Origin: server.URL, PeerURI: peer, RootCAs: roots, ClientCertificate: certificate, Timeout: 3 * time.Second,
	}, catalogue)
	if err != nil {
		t.Fatal(err)
	}
	return fixture
}

func (f *assignmentPlannerFixture) serve(t *testing.T, w http.ResponseWriter, r *http.Request, authorities *assignmentAuthorities) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.Method != http.MethodPost || r.URL.Path != "/v1/plan-assignment" ||
		r.URL.RawQuery != "" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" ||
		r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Cache-Control") != "no-store" {
		t.Error("assignment planner received an unexpected transport or credential")
		http.Error(w, "unexpected transport", http.StatusBadRequest)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil || bytes.Contains(raw, []byte(fixtureToken)) {
		t.Error("assignment planner received an invalid body or a public credential")
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	var packet assignmentPlannerRequest
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&packet); err != nil {
		t.Errorf("assignment planner received an invalid envelope: %v", err)
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	id, err := uuid.Parse(packet.RequestID)
	scope := packet.Scope
	address := scope.Address
	if err != nil || id.String() != packet.RequestID || id.Version() != 4 || packet.Version != 1 ||
		scope.InstallationID != fenceAudience || address.AccountID != fixtureAccount || address.ProjectID != fixtureProject ||
		address.ApplicationID != fixtureApplication || (address.EnvironmentID != fixtureEnvironment && address.EnvironmentID != secondEnvironment) ||
		(scope.ControllerSubjectID != controllerA && scope.ControllerSubjectID != controllerB) || packet.State.RouteRetirements == nil ||
		(scope.SpecRevision == "0") != (packet.State.Desired == nil) {
		t.Error("assignment planner received a different installation, address or state")
		http.Error(w, "invalid scope", http.StatusBadRequest)
		return
	}
	state, err := json.Marshal(packet.State)
	if err != nil {
		t.Errorf("encode fixture planner state: %v", err)
		http.Error(w, "invalid state", http.StatusBadRequest)
		return
	}
	canonical, err := jcs.Transform(state)
	if err != nil || packet.StateDigest != fmt.Sprintf("sha256:%x", sha256.Sum256(canonical)) {
		t.Error("assignment planner received a different state digest")
		http.Error(w, "invalid state digest", http.StatusBadRequest)
		return
	}
	if scope.PinnedTargetsDigest == "" {
		f.lastMutation.Store(&packet)
	}
	routes := make(map[string]bool)
	if packet.State.Desired != nil {
		for _, component := range packet.State.Desired.Components {
			if component.Route != nil {
				routes[component.Route.ID] = true
			}
		}
	}
	for _, retire := range packet.State.RouteRetirements {
		routes[retire.RouteID] = true
	}
	targets, err := authorities.planTargets(r.Context(), scope.ControllerSubjectID, scope.PinnedTargetsDigest, routes)
	if err != nil {
		http.Error(w, "planner unavailable", http.StatusServiceUnavailable)
		return
	}
	targets, _, valid := store.CanonicalFenceTargets(targets)
	if !valid {
		t.Error("fixture planner assembled invalid targets")
		http.Error(w, "invalid targets", http.StatusInternalServerError)
		return
	}
	outcome, stateDigest := "complete", packet.StateDigest
	if authorities.planOutdated.Load() {
		outcome = "outdated"
	}
	if f.wrongDigest.Load() {
		stateDigest = fmt.Sprintf("sha256:%064x", 0)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"version": packet.Version, "requestId": packet.RequestID, "scope": scope, "stateDigest": stateDigest,
		"outcome": outcome, "targets": targets,
	})
}

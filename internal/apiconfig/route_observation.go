// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/controlpull"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/rolloutbridge"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	routeObservationSocket      = "/run/iori/route-control/api/controller.sock"
	routeObservationInput       = infrastructureInput + "route-observation.json"
	nativeRouteObservationInput = infrastructureInput + "native-route-observation.json"
)

// Only the public binding is shared by the observation API and controller.
// They hold different credentials and independently derive the installation
// pin. A change of physical slot, allowed peer, or mode invalidates the pair.
type routeObservationBinding struct {
	Native           bool       `json:"native"`
	InstallationID   string     `json:"installationId"`
	WorkloadOwnerID  string     `json:"workloadOwnerId"`
	SlotTargetID     string     `json:"slotTargetId"`
	EvidenceTargetID string     `json:"evidenceTargetId"`
	ControllerID     string     `json:"controllerId"`
	Slot             effectSlot `json:"slot"`
	RouteTargetID    string     `json:"routeTargetId"`
	RouteID          string     `json:"routeId"`
	RouteVersion     string     `json:"routeVersion"`
	CallerURI        string     `json:"callerUri"`
	ListenerURI      string     `json:"listenerUri"`
	Timeout          Duration   `json:"timeout"`
}

func (b routeObservationBinding) compile() (rolloutbridge.NativeSampleScope, [sha256.Size]byte, error) {
	var zero rolloutbridge.NativeSampleScope
	var empty [sha256.Size]byte
	slot := b.Slot
	scope := rolloutbridge.NativeSampleScope{
		Route: routeledger.Scope{InstallationID: b.InstallationID, TargetID: b.RouteTargetID,
			Address: store.Address{AccountID: slot.AccountID, ProjectID: slot.ProjectID, ApplicationID: slot.ApplicationID, EnvironmentID: slot.EnvironmentID},
			RouteID: b.RouteID, RouteVersion: b.RouteVersion},
		SlotTargetID: b.SlotTargetID, EvidenceTargetID: b.EvidenceTargetID, ComponentID: slot.ComponentID, ControllerID: b.ControllerID,
	}
	if !scope.Route.Valid() || !jwsv1.ValidID(b.WorkloadOwnerID) || !jwsv1.ValidID(b.ControllerID) ||
		!jwsv1.ValidID(b.SlotTargetID) || !jwsv1.ValidID(b.EvidenceTargetID) || !jwsv1.ValidID(slot.ComponentID) ||
		!jwsv1.ValidID(slot.ClusterID) || !jwsv1.ValidID(slot.NamespaceUID) || !jwsv1.ValidID(slot.ServiceAccountUID) ||
		!jwsv1.ValidID(slot.DeploymentName) || !jwsv1.ValidID(slot.DeploymentUID) || len(slot.SelectorLabels) == 0 ||
		!ownerhttp.ValidPeerURI(b.CallerURI) || !ownerhttp.ValidPeerURI(b.ListenerURI) || b.ListenerURI == b.CallerURI ||
		b.Timeout.Value() <= 0 || b.Timeout.Value() > 3*time.Second {
		return zero, empty, errors.New("route observation requires exact controller, route, slot and API identities")
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return zero, empty, err
	}
	return scope, sha256.Sum256(raw), nil
}

type routeObservationAPIConfig struct {
	Version int                     `json:"version"`
	Binding routeObservationBinding `json:"binding"`
	Listen  ControllerListener      `json:"listen"`
}

// OpenRouteObservationAPI exposes a scoped workload API. A controller on the
// same Pod owns the Kubernetes readers, audit and journal publication.
func OpenRouteObservationAPI(ctx context.Context, path string) (*http.Server, func(), error) {
	return openRouteObservationAPI(ctx, path, routeObservationSocket)
}

func openRouteObservationAPI(ctx context.Context, path, socket string) (*http.Server, func(), error) {
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return nil, nil, errors.New("could not read trusted route observation API configuration")
	}
	defer clear(raw)
	var cfg routeObservationAPIConfig
	if err := decodeStrictJSON(raw, &cfg, "route observation API configuration"); err != nil {
		return nil, nil, err
	}
	if cfg.Version != 1 {
		return nil, nil, errors.New("route observation API requires version 1")
	}
	b := cfg.Binding
	scope, pin, err := b.compile()
	if err != nil {
		return nil, nil, err
	}
	server, err := ownerListener(cfg.Listen, "route observation API", b.Timeout.Value())
	if err != nil {
		return nil, nil, err
	}
	server.TLSConfig.MinVersion = tls.VersionTLS13
	leaf := server.TLSConfig.Certificates[0].Leaf
	if leaf == nil || len(leaf.URIs) != 1 || !ownerhttp.MatchesPeerURI(leaf, b.ListenerURI) {
		return nil, nil, errors.New("route observation API requires the pinned listener identity")
	}
	tasks, err := controlpull.Listen(ctx, socket)
	if err != nil {
		return nil, nil, err
	}
	closeTasks := func() { _ = tasks.Close() }
	server.Handler, err = rolloutbridge.NewObservationAPI(scope, b.CallerURI, b.Timeout.Value(), b.Native, pin, tasks)
	if err != nil {
		closeTasks()
		return nil, nil, err
	}
	return server, closeTasks, nil
}

func runRouteObservationController(ctx context.Context, path string) error {
	var handler controlpull.Handler
	var closeReaders func()
	var err error
	switch path {
	case routeObservationInput:
		handler, closeReaders, err = openRoutedObservationController(path)
	case nativeRouteObservationInput:
		handler, closeReaders, err = openNativeRouteObservationController(path)
	default:
		return errors.New("invalid route observation controller profile")
	}
	if err != nil {
		return err
	}
	defer closeReaders()
	return controlpull.Run(ctx, routeObservationSocket, 8, handler)
}

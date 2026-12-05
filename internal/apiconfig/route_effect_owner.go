// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/routeeffectapi"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

type routeEffectConfiguration struct {
	Version        int                `json:"version"`
	InstallationID string             `json:"installationId"`
	TargetID       string             `json:"targetId"`
	Timeout        Duration           `json:"timeout"`
	Control        ControllerListener `json:"control"`
	Controller     effectController   `json:"controller"`
	Slot           retiredRouteSlot   `json:"slot"`
	Proofs         AssignmentProof    `json:"proofs"`
	Signer         effectSigner       `json:"signer"`
	Database       Database           `json:"database"`
	WAL            WALConfig          `json:"wal"`
}

// OpenRouteEffectOwner prepares the external route controller's private
// listener. Iori's public and private APIs do not host this listener.
func OpenRouteEffectOwner(ctx context.Context, path string, kubernetes bool) (*http.Server, func(), error) {
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return nil, nil, errors.New("could not read trusted route effect owner configuration")
	}
	defer clear(raw)
	var cfg routeEffectConfiguration
	if err := decodeStrictJSON(raw, &cfg, "route effect owner configuration"); err != nil {
		return nil, nil, err
	}
	scope, peers, err := cfg.validate(kubernetes)
	if err != nil {
		return nil, nil, err
	}
	budget := cfg.Timeout.Value()
	server, err := jobListener(cfg.Control, cfg.Controller.ControlPeerURI).open("route effect control", budget)
	if err != nil {
		return nil, nil, err
	}
	release, err := cfg.install(ctx, server, scope, min(budget, 3*time.Second), peers)
	if err != nil {
		return nil, nil, err
	}
	return server, release, nil
}

func (cfg routeEffectConfiguration) validate(kubernetes bool) (routeledger.Scope, []string, error) {
	slot := cfg.Slot
	scope := routeledger.Scope{InstallationID: cfg.InstallationID, TargetID: cfg.TargetID, RouteID: slot.RouteID, RouteVersion: slot.RouteVersion,
		Address: store.Address{AccountID: slot.AccountID, ProjectID: slot.ProjectID, ApplicationID: slot.ApplicationID, EnvironmentID: slot.EnvironmentID}}
	if cfg.Version != 1 || !scope.Valid() || cfg.Timeout.Value() <= 0 || cfg.Timeout.Value() > 15*time.Second ||
		!validMaterialPath(cfg.Controller.BearerFile) || !validMaterialPath(cfg.Signer.SeedFile) || cfg.Controller.BearerFile == cfg.Signer.SeedFile {
		return routeledger.Scope{}, nil, errors.New("route effect owner requires version 1, an exact route binding, separate credentials and a bounded timeout")
	}
	if kubernetes && !kubernetesPodPort(cfg.Control.Address, "8443") {
		return routeledger.Scope{}, nil, errors.New("Kubernetes route effect owner must listen on all Pod addresses on port 8443")
	}
	peers := []string{cfg.Controller.ControlPeerURI, cfg.Controller.Connection.PeerURI, cfg.WAL.Owner.PeerURI}
	for i, peer := range peers {
		if !ownerhttp.ValidPeerURI(peer) || slices.Contains(peers[:i], peer) {
			return routeledger.Scope{}, nil, errors.New("route effect owner requires distinct pinned SPIFFE identities for its control listener and upstreams")
		}
	}
	return scope, peers, nil
}

func (cfg routeEffectConfiguration) install(ctx context.Context, server *http.Server, scope routeledger.Scope, timeout time.Duration, peers []string) (_ func(), err error) {
	verifier, signer, err := loadEffectProofTrust(cfg.Proofs, cfg.Signer,
		FenceScope{Kind: "routes", TargetID: scope.TargetID, Mechanism: routeledger.FenceMechanism}, "route")
	if err != nil {
		return nil, err
	}
	controller, err := loadWorkloadOwnerTransport(cfg.Controller.Connection, timeout, peers...)
	if err != nil {
		return nil, fmt.Errorf("route target client: %w", err)
	}
	peers = append(peers, controller.ClientCertificate.Leaf.URIs[0].String())
	walTransport, err := loadWorkloadOwnerTransport(cfg.WAL.Owner, cfg.WAL.Timeout.Value(), peers...)
	if err != nil {
		return nil, fmt.Errorf("route WAL client: %w", err)
	}
	wal, err := walauthority.New(walauthority.Config{InstallationID: cfg.InstallationID, Origin: walTransport.Origin, PeerURI: walTransport.PeerURI,
		RootCAs: walTransport.RootCAs, ClientCertificate: walTransport.ClientCertificate, Timeout: walTransport.Timeout})
	if err != nil {
		return nil, err
	}
	targets, err := controllertarget.Open(controllertarget.Config{Origin: controller.Origin, PeerURI: controller.PeerURI,
		RootCAs: controller.RootCAs, ClientCertificate: controller.ClientCertificate, Timeout: timeout,
		Credential: effectTokenFile(cfg.Controller.BearerFile, false), ControllerID: cfg.Controller.ID,
		AccountID: scope.Address.AccountID, PrivateAudience: cfg.Controller.PrivateAudience})
	if err != nil {
		return nil, err
	}
	var ledger *routeledger.Store
	release := func() {
		if ledger != nil {
			ledger.Close()
		}
		_ = targets.Close()
	}
	defer func() {
		if err != nil {
			release()
		}
	}()
	authority, err := controllertarget.NewRouteAuthority(scope, targets)
	if err != nil {
		return nil, err
	}
	database, err := cfg.Database.Load()
	if err != nil {
		return nil, err
	}
	startup, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ledger, err = routeledger.OpenWithDeclarations(startup, database, wal, authority)
	if err != nil {
		return nil, err
	}
	owner, err := routeledger.NewFenceOwner(ledger, routeledger.FenceOwnerConfig{Scope: scope, ControllerID: cfg.Controller.ID,
		Authority: authority, Verifier: verifier, Signer: signer})
	if err != nil {
		return nil, err
	}
	server.Handler, err = routeeffectapi.New(routeeffectapi.Config{Scope: scope, ControllerID: cfg.Controller.ID,
		PeerURI: cfg.Controller.ControlPeerURI, Timeout: cfg.Timeout.Value()}, owner)
	if err != nil {
		return nil, err
	}
	return release, nil
}

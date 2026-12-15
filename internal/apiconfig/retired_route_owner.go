// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/routeprobe"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

const retiredRouteOwnerName = "retired route owner"

type retiredRouteOwnerConfiguration struct {
	Version         int                     `json:"version"`
	InstallationID  string                  `json:"installationId"`
	TargetID        string                  `json:"targetId"`
	Timeout         Duration                `json:"timeout"`
	Listener        ControllerListener      `json:"listener"`
	ReaderPeerURI   string                  `json:"readerPeerUri"`
	Controller      *retiredRouteController `json:"controller,omitempty"`
	Slot            retiredRouteSlot        `json:"slot"`
	Database        Database                `json:"database"`
	CaptureDatabase *Database               `json:"captureDatabase,omitempty"`
	WAL             WALConfig               `json:"wal"`
	Active          *activeRouteObservation `json:"active,omitempty"`
}

type activeRouteObservation struct {
	ComponentID string `json:"componentId"`
	Endpoint    string `json:"endpoint"`
	ProbeCAFile string `json:"probeCaFile,omitempty"`
}

type retiredRouteController struct {
	ID      string `json:"id"`
	PeerURI string `json:"peerUri"`
}

type retiredRouteSlot struct {
	AccountID     string `json:"accountId"`
	ProjectID     string `json:"projectId"`
	ApplicationID string `json:"applicationId"`
	EnvironmentID string `json:"environmentId"`
	RouteID       string `json:"routeId"`
	RouteVersion  string `json:"routeVersion"`
}

// OpenRetiredRouteOwner prepares the private mTLS listener for an exact route
// binding. Collection requires a separate database profile for the same ledger.
func OpenRetiredRouteOwner(ctx context.Context, path string, kubernetes bool) (*http.Server, func(), error) {
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return nil, nil, errors.New("could not read trusted retired route owner configuration")
	}
	defer clear(raw)
	var cfg retiredRouteOwnerConfiguration
	if err := decodeStrictJSON(raw, &cfg, "retired route owner configuration"); err != nil {
		return nil, nil, err
	}
	slot := cfg.Slot
	scope := routeledger.Scope{InstallationID: cfg.InstallationID, TargetID: cfg.TargetID, RouteID: slot.RouteID, RouteVersion: slot.RouteVersion,
		Address: store.Address{AccountID: slot.AccountID, ProjectID: slot.ProjectID, ApplicationID: slot.ApplicationID, EnvironmentID: slot.EnvironmentID}}
	maxTimeout := 3 * time.Second
	if cfg.Active != nil && cfg.Controller != nil {
		maxTimeout = 10 * time.Second
	}
	if cfg.Version != 1 || !scope.Valid() || cfg.Timeout.Value() <= 0 || cfg.Timeout.Value() > maxTimeout {
		return nil, nil, errors.New("route snapshot owner requires version 1, an exact route binding and a bounded timeout")
	}
	if kubernetes && !kubernetesPodPort(cfg.Listener.Address, "8443") {
		return nil, nil, errors.New("Kubernetes retired route owner must listen on all Pod addresses on port 8443")
	}
	if (cfg.Controller != nil) != (cfg.CaptureDatabase != nil) {
		return nil, nil, errors.New("retired route owner requires controller and captureDatabase together")
	}
	if cfg.CaptureDatabase != nil && cfg.CaptureDatabase.DSNFile == cfg.Database.DSNFile {
		return nil, nil, errors.New("retired route owner requires separate database and captureDatabase DSN files")
	}
	server, err := cfg.openListener()
	if err != nil {
		return nil, nil, err
	}
	owner := effectreadback.RetiredRouteOwnerConfig{Scope: scope, ReaderURI: cfg.ReaderPeerURI, Timeout: cfg.Timeout.Value()}
	if cfg.Controller != nil {
		owner.ControllerURI, owner.ControllerID = cfg.Controller.PeerURI, cfg.Controller.ID
	}
	if cfg.WAL.Owner.PeerURI == owner.ReaderURI || (owner.ControllerURI != "" && cfg.WAL.Owner.PeerURI == owner.ControllerURI) {
		return nil, nil, errors.New("retired route owner requires a separate WAL authority identity")
	}
	walPeer, err := loadWorkloadOwnerTransport(cfg.WAL.Owner, cfg.WAL.Timeout.Value(), owner.ReaderURI, owner.ControllerURI, cfg.WAL.Owner.PeerURI)
	if err != nil {
		return nil, nil, err
	}
	wal, err := walauthority.New(walauthority.Config{InstallationID: cfg.InstallationID, Profile: cfg.WAL.Profile, Origin: walPeer.Origin,
		PeerURI: walPeer.PeerURI, ClientCertificate: walPeer.ClientCertificate, RootCAs: walPeer.RootCAs, Timeout: walPeer.Timeout})
	if err != nil {
		return nil, nil, err
	}
	database, err := cfg.Database.Load()
	if err != nil {
		return nil, nil, fmt.Errorf("load retired route owner database: %w", err)
	}
	var captureDatabase *pgxpool.Config
	if cfg.CaptureDatabase != nil {
		captureDatabase, err = cfg.CaptureDatabase.Load()
		if err != nil {
			return nil, nil, fmt.Errorf("load retired route owner captureDatabase: %w", err)
		}
	}
	startup, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if active := cfg.Active; active != nil {
		options := routeledger.ActiveStoreConfig{Scope: scope, ComponentID: active.ComponentID, Endpoint: active.Endpoint,
			ControllerID: owner.ControllerID}
		if cfg.Controller != nil {
			roots, err := LoadRoots(active.ProbeCAFile)
			if err != nil {
				return nil, nil, errors.New("active route collector requires a configured probe CA")
			}
			options.Probe, err = routeprobe.New(active.Endpoint, roots)
			if err != nil {
				return nil, nil, err
			}
		} else if active.ProbeCAFile != "" {
			return nil, nil, errors.New("active route probe CA is only used by the collector")
		}
		ledger, err := routeledger.OpenActive(startup, database, captureDatabase, wal, options)
		if err != nil {
			return nil, nil, err
		}
		server.Handler, err = effectreadback.NewActiveRouteOwner(effectreadback.ActiveRouteOwnerConfig{
			Scope: scope, ComponentID: active.ComponentID, Endpoint: active.Endpoint,
			ReaderURI: owner.ReaderURI, ControllerURI: owner.ControllerURI, ControllerID: owner.ControllerID, Timeout: owner.Timeout,
		}, ledger)
		if err != nil {
			ledger.Close()
			return nil, nil, err
		}
		return server, ledger.Close, nil
	}
	ledger, err := routeledger.OpenRetired(startup, database, captureDatabase, wal, scope, owner.ControllerID)
	if err != nil {
		return nil, nil, err
	}
	server.Handler, err = effectreadback.NewRetiredRouteOwner(owner, ledger)
	if err != nil {
		ledger.Close()
		return nil, nil, err
	}
	return server, ledger.Close, nil
}

func (cfg retiredRouteOwnerConfiguration) openListener() (*http.Server, error) {
	if !ownerhttp.ValidPeerURI(cfg.ReaderPeerURI) {
		return nil, errors.New("retired route owner requires a pinned Iori reader SPIFFE identity")
	}
	var controllerURI string
	if cfg.Controller != nil {
		controllerURI = cfg.Controller.PeerURI
		if cfg.Controller.ID == "" || !ownerhttp.ValidPeerURI(controllerURI) || controllerURI == cfg.ReaderPeerURI {
			return nil, errors.New("retired route owner requires distinct pinned reader and controller SPIFFE identities")
		}
	}
	server, err := ownerListener(cfg.Listener, retiredRouteOwnerName, cfg.Timeout.Value())
	if err != nil {
		return nil, err
	}
	server.TLSConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) != 0 && len(state.PeerCertificates) != 0 {
			leaf := state.PeerCertificates[0]
			if ownerhttp.MatchesPeerURI(leaf, cfg.ReaderPeerURI) ||
				(controllerURI != "" && ownerhttp.MatchesPeerURI(leaf, controllerURI)) {
				return nil
			}
		}
		return errors.New("retired route owner peer certificate does not match its installed SPIFFE identities")
	}
	return server, nil
}

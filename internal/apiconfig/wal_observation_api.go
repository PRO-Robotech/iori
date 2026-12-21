// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

const (
	walObservationPath    = "/internal/iori/v1/wal-observations"
	walObservationTimeout = 3 * time.Second
)

func (c walOwnerConfiguration) validateObservationSource() error {
	if c.ControllerObservations {
		if c.Profile != walauthority.ProfileKindSingleNode || c.Timeout.Value() != walObservationTimeout ||
			c.Listen.Address != ":10443" || c.CallerURI != installationAPIProxyURI ||
			c.Kubernetes != nil || c.Quorum != nil || c.KindInstallation != nil || c.Postgres != nil {
			return errors.New("installed WAL API requires the controller as its only observation source")
		}
		return nil
	}
	if c.Profile == walauthority.ProfileKindSingleNode &&
		(c.Postgres == nil || c.Kubernetes == nil || c.Postgres.CNPG == nil && c.KindInstallation == nil) {
		return errors.New("kind-single-node WAL owner requires Kubernetes admission and CNPG observation")
	}
	if c.Postgres == nil {
		return errors.New("missing WAL PostgreSQL observation source")
	}
	return nil
}

// The proxy can only hand out a single request to a waiting, authenticated
// controller. It neither opens an outbound connection nor caches a decision.
func openWALPublicationAPI(ctx context.Context, cfg walauthority.OwnerConfig) (http.Handler, func() error, error) {
	var pin [sha256.Size]byte
	for _, caller := range cfg.AllowedCallers {
		if caller.Role == "assignmentController" && caller.URI == installationControllerProxyURI {
			pin = caller.SPKISHA256
		}
	}
	if pin == ([sha256.Size]byte{}) {
		return nil, nil, errors.New("missing enrolled WAL observation controller")
	}
	live, cancel := context.WithCancel(ctx)
	queue := ownerhttp.NewObservationQueue(live)
	api, err := walauthority.NewKindPublicationAPI(live, cfg, queue.Observe)
	if err != nil {
		cancel()
		return nil, nil, err
	}
	observations := controllerObservationHandler(walObservationPath, pin, queue)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == walObservationPath {
			observations.ServeHTTP(w, r)
			return
		}
		api.ServeHTTP(w, r)
	}), func() error { cancel(); return nil }, nil
}

// The Job and WAL publication APIs share a controller identity, but admit
// distinct paths, server-side queues and request contracts.
func controllerObservationHandler(path string, pin [sha256.Size]byte, queue *ownerhttp.ObservationQueue) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.RequestURI != path || r.URL.Path != path || pin == ([sha256.Size]byte{}) ||
			r.TLS == nil || !ownerhttp.PeerValidAt(*r.TLS, time.Now()) ||
			!ownerhttp.MatchesPeerURI(r.TLS.PeerCertificates[0], installationControllerProxyURI) ||
			sha256.Sum256(r.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo) != pin {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		queue.ServeHTTP(w, r)
	})
}

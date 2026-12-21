// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/controlpull"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

const (
	walObservationPath    = "/internal/iori/v1/wal-observations"
	walObservationTimeout = 3 * time.Second
)

func (c walOwnerConfiguration) validateObservationSource() error {
	backendConfigured := c.Kubernetes != nil || c.Quorum != nil || c.KindInstallation != nil || c.Postgres != nil
	switch {
	case c.LocalController:
		if c.Profile != walauthority.ProfileKindSingleNode || c.ControllerObservations || backendConfigured {
			return errors.New("local Kind WAL API requires the same-Pod controller as its only observation source")
		}
	case c.ControllerObservations:
		if c.Profile != walauthority.ProfileKindSingleNode || c.Timeout.Value() != walObservationTimeout ||
			c.Listen.Address != ":10443" || c.CallerURI != installationAPIProxyURI || backendConfigured {
			return errors.New("installed WAL API requires the assignment controller as its only observation source")
		}
	case c.Profile == walauthority.ProfileKindSingleNode || c.KindInstallation != nil:
		return errors.New("Kind WAL APIs require a separately running observation controller")
	case c.Postgres == nil:
		return errors.New("missing WAL PostgreSQL observation source")
	}
	return nil
}

func openLocalWALPublicationAPI(ctx context.Context, cfg walauthority.OwnerConfig, socket string) (http.Handler, func() error, error) {
	live, cancel := context.WithCancel(ctx)
	queue, err := controlpull.Listen(live, socket)
	if err != nil {
		cancel()
		return nil, nil, err
	}
	closeQueue := func() error {
		cancel()
		return queue.Close()
	}
	api, err := walauthority.NewKindPublicationAPI(live, cfg, func(ctx context.Context, intent []byte) ([]byte, error) {
		return queue.Exchange(ctx, intent, nil)
	})
	if err != nil {
		return nil, nil, errors.Join(err, closeQueue())
	}
	return api, closeQueue, nil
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

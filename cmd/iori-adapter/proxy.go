// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"

	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/apiconfig"
	"github.com/PRO-Robotech/iori/internal/apiserver"
)

// Each mode retains the handler, TLS policy and provider configuration of its
// standalone command.
type proxyOpenListener func(context.Context, string) (*http.Server, func() error, error)

const (
	workloadDeliveryMode        = "workload-delivery"
	installationObservationMode = "installation-observation"
)

func proxyMode(mode string) proxyOpenListener {
	switch mode {
	case "registry":
		return proxyOpener(openRegistry)
	case "kubernetes":
		return proxyOpener(apiconfig.OpenKubernetesReadback)
	case "route-reference":
		return proxyOpener(apiconfig.OpenRouteReferenceOwner)
	case "database-reference":
		return proxyOpener(apiconfig.OpenInstalledDatabaseReferenceOwner)
	case "openbao-user":
		return proxyOpener(apiconfig.OpenVaultRoute)
	case "openbao-workload":
		return proxyOpener(openWorkloadRoute)
	case workloadDeliveryMode:
		return proxyOpener(openWorkloadDelivery)
	case "postgres-wal":
		return apiconfig.OpenWALOwner
	case "vault-projection-proof":
		return proxyOpener(apiconfig.OpenVaultProjectionProofOwner)
	default:
		return nil
	}
}

func proxyOpener(open openListener) proxyOpenListener {
	return func(ctx context.Context, path string) (*http.Server, func() error, error) {
		server, release, err := open(ctx, path)
		if release == nil {
			return server, nil, err
		}
		return server, func() error {
			release()
			return nil
		}, err
	}
}

func validateProxyListener(profile apiconfig.ProxyListener, server *http.Server) error {
	if server == nil || server.Handler == nil || server.TLSConfig == nil || len(server.TLSConfig.Certificates) == 0 {
		return fmt.Errorf("proxy listener %q requires a typed HTTPS handler and server certificate", profile.Name)
	}
	config := server.TLSConfig
	if profile.Mode == workloadDeliveryMode {
		// This mode uses the delivery owner's bound Pod tokens at /v1/prepare.
		if config.ClientAuth != tls.NoClientCert || config.ClientCAs != nil ||
			config.MinVersion != tls.VersionTLS13 || config.GetConfigForClient != nil {
			return fmt.Errorf("proxy listener %q requires server-only TLS 1.3 for workload delivery", profile.Name)
		}
		return nil
	}
	if config.ClientAuth != tls.RequireAndVerifyClientCert || config.ClientCAs == nil || config.MinVersion < tls.VersionTLS12 {
		return fmt.Errorf("proxy listener %q requires a typed handler and verified mTLS", profile.Name)
	}
	return nil
}

type proxyListener struct {
	name    string
	server  *http.Server
	socket  net.Listener
	release func() error
}

func runProxy(ctx context.Context, path string) (err error) {
	profiles, err := apiconfig.LoadProxyListeners(path)
	if err != nil {
		return err
	}
	for _, profile := range profiles {
		if profile.Mode != installationObservationMode && proxyMode(profile.Mode) == nil {
			return fmt.Errorf("proxy listener %q requires a supported mode", profile.Name)
		}
	}

	listeners := make([]proxyListener, 0, len(profiles))
	defer func() {
		for i := len(listeners) - 1; i >= 0; i-- {
			if listeners[i].socket != nil {
				_ = listeners[i].socket.Close()
			}
			if listeners[i].release != nil {
				if closeErr := listeners[i].release(); closeErr != nil {
					err = errors.Join(err, fmt.Errorf("release proxy listener %q: %w", listeners[i].name, closeErr))
				}
			}
		}
	}()

	for _, profile := range profiles {
		if err := ctx.Err(); err != nil {
			return err
		}
		if profile.Mode == installationObservationMode {
			sample, reader, release, err := apiconfig.OpenInstallationObservation(ctx, profile.ConfigFile)
			if err != nil {
				return fmt.Errorf("open proxy listeners %q: %w", profile.Name, err)
			}
			listeners = append(listeners,
				proxyListener{name: profile.Name + "-sample", server: sample},
				proxyListener{name: profile.Name + "-readback", server: reader, release: func() error {
					release()
					return nil
				}},
			)
			if err := validateProxyListener(profile, sample); err != nil {
				return err
			}
			if err := validateProxyListener(profile, reader); err != nil {
				return err
			}
			continue
		}
		server, release, err := proxyMode(profile.Mode)(ctx, profile.ConfigFile)
		if err != nil {
			return fmt.Errorf("open proxy listener %q: %w", profile.Name, err)
		}
		listeners = append(listeners, proxyListener{name: profile.Name, server: server, release: release})
		if err := validateProxyListener(profile, server); err != nil {
			return err
		}
	}

	// Prepare every provider and bind every socket before serving any requests.
	var listen net.ListenConfig
	for i := range listeners {
		item := &listeners[i]
		item.socket, err = listen.Listen(ctx, "tcp", item.server.Addr)
		if err != nil {
			return fmt.Errorf("could not bind proxy listener %q: %w", item.name, err)
		}
	}

	group, serving := errgroup.WithContext(ctx)
	for _, item := range listeners {
		group.Go(func() error {
			if err := apiserver.ServeBoundOwner(serving, item.socket, item.server, item.name); err != nil {
				return err
			}
			if serving.Err() == nil {
				return fmt.Errorf("proxy listener %q stopped", item.name)
			}
			return nil
		})
	}
	return group.Wait()
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"

	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/apiconfig"
	"github.com/PRO-Robotech/iori/internal/apiserver"
)

// Each mode retains the handler, TLS policy and provider configuration of its
// standalone command. Effect and enrollment commands have separate lifecycles.
func proxyMode(mode string) openListener {
	switch mode {
	case "registry":
		return openRegistry
	case "kubernetes":
		return apiconfig.OpenKubernetesReadback
	case "route-reference":
		return apiconfig.OpenRouteReferenceOwner
	case "database-reference":
		return apiconfig.OpenInstalledDatabaseReferenceOwner
	case "openbao-user":
		return apiconfig.OpenVaultRoute
	case "openbao-workload":
		return openWorkloadRoute
	default:
		return nil
	}
}

type proxyListener struct {
	name    string
	server  *http.Server
	socket  net.Listener
	release func()
}

func runProxy(ctx context.Context, path string) error {
	profiles, err := apiconfig.LoadProxyListeners(path)
	if err != nil {
		return err
	}
	for _, profile := range profiles {
		if proxyMode(profile.Mode) == nil {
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
				listeners[i].release()
			}
		}
	}()

	for _, profile := range profiles {
		if err := ctx.Err(); err != nil {
			return err
		}
		server, release, err := proxyMode(profile.Mode)(ctx, profile.ConfigFile)
		if err != nil {
			return fmt.Errorf("open proxy listener %q: %w", profile.Name, err)
		}
		listeners = append(listeners, proxyListener{name: profile.Name, server: server, release: release})
		if server == nil || server.Handler == nil || server.TLSConfig == nil ||
			server.TLSConfig.ClientAuth != tls.RequireAndVerifyClientCert || server.TLSConfig.ClientCAs == nil ||
			server.TLSConfig.MinVersion < tls.VersionTLS12 || len(server.TLSConfig.Certificates) == 0 {
			return fmt.Errorf("proxy listener %q requires a typed handler and verified mTLS", profile.Name)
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

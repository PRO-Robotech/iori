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
type proxyOpenPair func(context.Context, string) (*http.Server, *http.Server, func(), error)
type proxyOpenProfile func(context.Context, apiconfig.ProxyListener) ([]proxyListener, error)

const workloadDeliveryMode = "workload-delivery"

func proxyMode(mode string) proxyOpenListener {
	switch mode {
	case apiconfig.ProxyApplicationMetricsMode:
		return proxyOpener(apiconfig.OpenApplicationMetrics)
	case "registry":
		return proxyOpener(openRegistry)
	case "openbao-user":
		return proxyOpener(apiconfig.OpenVaultRoute)
	case apiconfig.ProxyVaultWorkloadMode:
		return proxyOpener(openWorkloadRoute)
	case workloadDeliveryMode:
		return proxyOpener(openWorkloadDelivery)
	case "postgres-wal":
		return apiconfig.OpenWALOwner
	case "vault-projection-proof":
		return proxyOpener(apiconfig.OpenProxyVaultProof)
	default:
		return nil
	}
}

func proxyOpener(open openListener) proxyOpenListener {
	return func(ctx context.Context, path string) (*http.Server, func() error, error) {
		server, release, err := open(ctx, path)
		return server, proxyRelease(release), err
	}
}

func proxyProfileMode(mode string) proxyOpenProfile {
	switch mode {
	case "kubernetes":
		return singleProxyOpener(proxyOpener(apiconfig.OpenKubernetesReadback))
	case "postgres-wal":
		return singleProxyOpener(apiconfig.OpenWALPublication)
	case apiconfig.ProxyDatabaseWorkloadMode:
		return pairedProxyOpener(apiconfig.OpenConfiguredDatabaseWorkload)
	case apiconfig.ProxyInstallationObservationMode:
		return pairedProxyOpener(apiconfig.OpenInstallationObservation)
	}
	return singleProxyOpener(proxyMode(mode))
}

func singleProxyOpener(open proxyOpenListener) proxyOpenProfile {
	if open == nil {
		return nil
	}
	return func(ctx context.Context, profile apiconfig.ProxyListener) ([]proxyListener, error) {
		server, release, err := open(ctx, profile.ConfigFile)
		return []proxyListener{{name: profile.Name, server: server, release: release}}, err
	}
}

func pairedProxyOpener(open proxyOpenPair) proxyOpenProfile {
	return func(ctx context.Context, profile apiconfig.ProxyListener) ([]proxyListener, error) {
		first, second, release, err := open(ctx, profile.ConfigFile)
		names := profile.SocketNames()
		return []proxyListener{
			{name: names[0], server: first},
			{name: names[1], server: second, release: proxyRelease(release)},
		}, err
	}
}

func proxyRelease(release func()) func() error {
	if release == nil {
		return nil
	}
	return func() error {
		release()
		return nil
	}
}

func validateProxyListener(profile apiconfig.ProxyListener, server *http.Server) error {
	if server == nil || server.Handler == nil || server.TLSConfig == nil {
		return fmt.Errorf("proxy listener %q requires a typed HTTPS handler and server certificate", profile.Name)
	}
	config := server.TLSConfig
	if profile.Mode == apiconfig.ProxyApplicationMetricsMode {
		if len(config.Certificates) != 0 || config.GetConfigForClient == nil || config.GetCertificate != nil ||
			config.MinVersion != tls.VersionTLS13 || !config.SessionTicketsDisabled || config.VerifyConnection == nil ||
			config.ClientAuth != tls.RequireAndVerifyClientCert || config.ClientCAs == nil {
			return fmt.Errorf("proxy listener %q requires the protected metrics TLS profile", profile.Name)
		}
		live, err := config.GetConfigForClient(nil)
		if err != nil || live == nil || len(live.Certificates) != 1 || live.Certificates[0].Leaf == nil || live.Certificates[0].PrivateKey == nil ||
			live.GetConfigForClient != nil || live.GetCertificate != nil || live.VerifyConnection == nil ||
			live.MinVersion != tls.VersionTLS13 || !live.SessionTicketsDisabled || live.ClientAuth != tls.RequireAndVerifyClientCert || live.ClientCAs == nil {
			return fmt.Errorf("proxy listener %q requires a rotating TLS 1.3 identity and a pinned API client", profile.Name)
		}
		return nil
	}
	if len(config.Certificates) == 0 {
		if (profile.Mode != "vault-projection-proof" && profile.Mode != "postgres-wal") || config.GetCertificate == nil || config.GetConfigForClient != nil ||
			config.MinVersion != tls.VersionTLS13 || !config.SessionTicketsDisabled {
			return fmt.Errorf("proxy listener %q requires a typed HTTPS handler and server certificate", profile.Name)
		}
		cert, err := config.GetCertificate(nil)
		if err != nil || cert == nil || cert.Leaf == nil || cert.PrivateKey == nil || len(cert.Certificate) == 0 {
			return fmt.Errorf("proxy listener %q requires its projected server certificate", profile.Name)
		}
	}
	if profile.Mode == workloadDeliveryMode {
		// This mode uses the delivery owner's bound Pod tokens at /v1/prepare.
		if config.ClientAuth != tls.NoClientCert || config.ClientCAs != nil ||
			config.MinVersion != tls.VersionTLS13 || config.GetConfigForClient != nil {
			return fmt.Errorf("proxy listener %q requires server-only TLS 1.3 for workload delivery", profile.Name)
		}
		return nil
	}
	if profile.Mode == apiconfig.ProxyDatabaseWorkloadMode &&
		(config.MinVersion != tls.VersionTLS13 || (config.MaxVersion != 0 && config.MaxVersion < tls.VersionTLS13) || config.GetConfigForClient != nil) {
		return fmt.Errorf("proxy listener %q requires TLS 1.3 for database workloads", profile.Name)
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

func runProxy(ctx context.Context, path string) error {
	profiles, err := apiconfig.LoadProxyListeners(path)
	if err != nil {
		return err
	}
	return serveProxy(ctx, profiles, proxyProfileMode)
}

func serveProxy(ctx context.Context, profiles []apiconfig.ProxyListener, mode func(string) proxyOpenProfile) (err error) {
	openers := make([]proxyOpenProfile, len(profiles))
	for i, profile := range profiles {
		openers[i] = mode(profile.Mode)
		if openers[i] == nil {
			return fmt.Errorf("proxy listener %q requires a supported mode", profile.Name)
		}
	}

	// A listener failure must cancel all outstanding observation streams
	// before Shutdown waits for idle HTTP/2 requests. Bind failures must
	// also stop background readers before releasing their shared clients.
	group, serving := errgroup.WithContext(ctx)
	ctx, stop := context.WithCancel(apiconfig.WithProxyAPIs(serving))
	listeners := make([]proxyListener, 0, len(profiles))
	defer func() {
		stop()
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

	for i, profile := range profiles {
		if err := ctx.Err(); err != nil {
			return err
		}
		opened, openErr := openers[i](ctx, profile)
		listeners = append(listeners, opened...)
		if openErr != nil {
			if len(opened) > 1 {
				return fmt.Errorf("open proxy listeners %q: %w", profile.Name, openErr)
			}
			return fmt.Errorf("open proxy listener %q: %w", profile.Name, openErr)
		}
		for _, listener := range opened {
			profile.Name = listener.name
			if err := validateProxyListener(profile, listener.server); err != nil {
				return err
			}
		}
	}

	if err := apiconfig.ValidateProxyAPIs(ctx); err != nil {
		return err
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

	for i := range listeners {
		item := &listeners[i]
		socket := item.socket
		item.socket = nil // ServeBoundOwner takes ownership after all sockets are bound.
		group.Go(func() error {
			if err := apiserver.ServeBoundOwner(serving, socket, item.server, item.name); err != nil {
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

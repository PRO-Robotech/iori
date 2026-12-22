// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package apiserver runs the public, controller, operations and private owner listeners.
package apiserver

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/grpcsrv"
	"google.golang.org/grpc"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apigrpc"
	"github.com/PRO-Robotech/iori/internal/apihttp"
	"github.com/PRO-Robotech/iori/internal/applicationpublish"
	"github.com/PRO-Robotech/iori/internal/cliportal"
	"github.com/PRO-Robotech/iori/internal/metricsgrant"
	"github.com/PRO-Robotech/iori/internal/platformgateway"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// Config explicitly assigns each listener and its transport credentials.
type Config struct {
	ACLController                             *http.Server
	PublicAddress, PrivateAddress, OpsAddress string
	PublicCertificate, PrivateCertificate     tls.Certificate
	ControllerRoots                           *x509.CertPool
	GatewayIdentity                           metricsgrant.ServerMaterial
	Maintenance                               *http.Server
	VaultProjectionAuthority                  *http.Server
	ShutdownTimeout                           time.Duration
	CeremonyAvailable                         bool
	PublicLogin                               *cliportal.PublicLogin
	Browser                                   *cliportal.BrowserProfile
	BrowserSessions                           http.Handler
	ImagePipeline                             *applicationpublish.Gate
	ImageImportAuthority                      *http.Server
}

// Dependencies supplies the assembled API and ownership of each admission path.
// PublicAuthority must be the authority used to construct Service.
// ControllerVerifier must authenticate with PrivateAuthority.
type Dependencies struct {
	Service                 *service.Service
	PublicAuthority         access.Authority
	VaultCredentials        apihttp.VaultCredentialBinder
	PrivateAuthority        access.Authority
	ControllerVerifier      apigrpc.ControllerVerifier
	EmptyControllerCatalog  bool
	CheckReadiness          func(context.Context) (database, durability error)
	Metrics                 http.Handler
	PublicMetrics           *apihttp.Metrics
	PrivateMetrics          *grpcsrv.ServerLatency
	ScopedObservationSlots  []apigrpc.ScopedObservationSlot
	ScopedObservationGuards []ScopedObservationGuard
	ProjectionMetadataSlots []ProjectionMetadataSlot
}

// ErrShutdownTimeout reports expiry of the shared listener drain budget.
var ErrShutdownTimeout = errors.New("API listener shutdown budget expired")

// Server owns a single use of the configured listeners.
type Server struct {
	config  Config
	public  *http.Server
	private *apigrpc.Server
	ops     *http.Server
	probes  *probes
	started atomic.Bool
}

// New validates listener and dependency configuration before binding any ports.
func New(cfg Config, deps Dependencies) (*Server, error) {
	if err := validateConfig(cfg); err != nil {
		return nil, err
	}
	if deps.Service == nil || deps.PublicAuthority == nil || deps.PrivateAuthority == nil || deps.ControllerVerifier == nil {
		return nil, errors.New("API requires a service and both admission authorities")
	}
	if deps.CheckReadiness == nil || deps.Metrics == nil {
		return nil, errors.New("API requires a readiness probe and a metrics handler")
	}
	probes := newProbes(deps.CheckReadiness, deps.Metrics)
	api, err := apihttp.NewObservedWithVaultCredential(deps.Service, deps.PublicAuthority, cfg.CeremonyAvailable || cfg.PublicLogin != nil,
		probes.accepting.Load, deps.PublicMetrics, deps.VaultCredentials)
	if err != nil {
		return nil, errors.New("could not register public API")
	}
	public := api
	if cfg.ImagePipeline != nil {
		public = cfg.ImagePipeline.Mount(public, probes.accepting.Load)
	}
	if cfg.PublicLogin != nil {
		login, err := cfg.PublicLogin.WithLocalReads(func(origin string) (http.RoundTripper, error) {
			return platformgateway.NewPortalReadDispatcher(origin, deps.PublicAuthority, api)
		})
		if err != nil {
			return nil, err
		}
		public = login.Mount(public, probes.accepting.Load)
	}
	if cfg.Browser != nil || cfg.BrowserSessions != nil {
		if cfg.Browser == nil || cfg.BrowserSessions == nil || cfg.PublicLogin == nil || cfg.GatewayIdentity == nil {
			return nil, errors.New("browser reads require a complete Gateway mTLS and session profile")
		}
		public, err = platformgateway.BrowserAPI(*cfg.Browser, cfg.BrowserSessions, public, probes.accepting.Load)
		if err != nil {
			return nil, err
		}
	}
	private, err := openPrivateListener(cfg, deps, probes.accepting.Load)
	if err != nil {
		return nil, err
	}
	server := &Server{config: cfg, public: newHTTPServer(public), private: private, ops: newHTTPServer(probes), probes: probes}
	server.public.TLSConfig = &tls.Config{
		Certificates: []tls.Certificate{cfg.PublicCertificate},
		MinVersion:   tls.VersionTLS12,
	}
	if cfg.GatewayIdentity != nil {
		server.public.TLSConfig, err = metricsgrant.ServerTLS(metricsgrant.GatewayCaller, cfg.GatewayIdentity)
		if err != nil {
			return nil, err
		}
	}
	return server, nil
}

func openPrivateListener(cfg Config, deps Dependencies, accepting func() bool) (*apigrpc.Server, error) {
	if deps.EmptyControllerCatalog {
		if deps.Service.AssignmentsEnabled() || len(deps.ScopedObservationSlots) != 0 ||
			len(deps.ScopedObservationGuards) != 0 || len(deps.ProjectionMetadataSlots) != 0 {
			return nil, errors.New("an empty controller catalog cannot install controller operations or observation handlers")
		}
		return apigrpc.NewObserved(cfg.PrivateCertificate, cfg.ControllerRoots, apigrpc.ClosedControllerAdmission{},
			&ioriv1.UnimplementedInternalControllerServiceServer{}, &operation.UnimplementedOperationServiceServer{},
			accepting, deps.PrivateMetrics)
	}
	controller := deps.Service.Controller(deps.PrivateAuthority)
	if controller == nil {
		return nil, errors.New("API requires an enabled controller service")
	}
	slots, err := installScopedObservationGuards(controller, deps.ScopedObservationSlots, deps.ScopedObservationGuards)
	if err != nil {
		return nil, err
	}
	confirm := func(ctx context.Context, target workloadobservation.ObservationTarget) error {
		return controller.ConfirmScopedWorkloadObservation(ctx, service.ScopedWorkloadObservationTarget{
			Address: target.Scope.Address, ControllerID: target.ControllerID, WorkloadTargetID: target.WorkloadTargetID,
			AssignmentGeneration: target.Scope.AssignmentGeneration, SpecRevision: target.Scope.SpecRevision,
			NormalizationVersion: target.NormalizationVersion, SpecDigest: target.SpecDigest,
			ProtectedTargetsDigest: target.Scope.ProtectedTargetsDigest, TrustedBuildDigest: target.TrustedBuildDigest,
		})
	}
	var scoped *apigrpc.ScopedObservationHandler
	if len(slots) != 0 {
		scoped, err = apigrpc.NewScopedObservationHandler(deps.ControllerVerifier, confirm, slots)
		if err != nil {
			return nil, err
		}
	}
	projection, err := installProjectionMetadata(controller, deps.ControllerVerifier, confirm, deps.ProjectionMetadataSlots)
	if err != nil {
		return nil, err
	}
	private, err := apigrpc.NewObservedWithObservationHandlers(cfg.PrivateCertificate, cfg.ControllerRoots, deps.ControllerVerifier,
		controller, controller.Operations(), accepting, deps.PrivateMetrics, scoped, projection)
	if err != nil {
		return nil, errors.New("could not register private API")
	}
	return private, nil
}

func validateConfig(cfg Config) error {
	addresses := make(map[string]struct{})
	for _, listener := range cfg.listeners() {
		host, port, err := net.SplitHostPort(listener.address)
		portNumber, portErr := strconv.ParseUint(port, 10, 16)
		if err != nil || portErr != nil || portNumber == 0 || strings.ContainsAny(host, " \t\r\n/?#@") {
			return fmt.Errorf("%s listener requires an explicit TCP address and port", listener.name)
		}
		if _, found := addresses[listener.address]; found {
			return errors.New("API listeners require distinct addresses")
		}
		addresses[listener.address] = struct{}{}
	}
	for _, listener := range cfg.ownerListeners() {
		trust := listener.server.TLSConfig
		if listener.server == cfg.ACLController {
			if listener.server.Handler == nil || listener.server.Addr != ":11444" || trust == nil ||
				trust.MinVersion < tls.VersionTLS13 || trust.ClientAuth != tls.NoClientCert || trust.ClientCAs != nil ||
				trust.GetConfigForClient != nil || !validOwnerServerCertificate(trust, true) {
				return errors.New("ACL API requires a dedicated TLS 1.3 listener and Kaname admission")
			}
			continue
		}
		if listener.server.Handler == nil || trust == nil || trust.ClientAuth != tls.RequireAndVerifyClientCert ||
			trust.ClientCAs == nil || trust.ClientCAs.Equal(x509.NewCertPool()) ||
			!validOwnerServerCertificate(trust, listener.server == cfg.VaultProjectionAuthority) {
			if listener.server == cfg.Maintenance {
				return errors.New("maintenance API requires a handler and verified mTLS")
			}
			return fmt.Errorf("%s requires a handler and verified mTLS", listener.name)
		}
	}
	if cfg.VaultProjectionAuthority != nil && cfg.VaultProjectionAuthority.TLSConfig.MinVersion < tls.VersionTLS13 {
		return errors.New("Vault projection authority requires TLS 1.3")
	}
	if cfg.ShutdownTimeout <= 0 {
		return errors.New("API listeners require a positive shutdown timeout")
	}
	if !validServerCertificate(cfg.PublicCertificate) || !validServerCertificate(cfg.PrivateCertificate) {
		return errors.New("API requires valid public and private server certificates and keys")
	}
	if cfg.ControllerRoots == nil || cfg.ControllerRoots.Equal(x509.NewCertPool()) {
		return errors.New("private API requires explicit controller client trust roots")
	}
	return nil
}

func newHTTPServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      7 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    32 << 10,
		// net/http can log unconstrained TLS and panic details.
		ErrorLog: log.New(io.Discard, "", 0),
	}
}

type listenerAddress struct {
	name, address string
}

func (cfg Config) listeners() []listenerAddress {
	surfaces := []listenerAddress{{"public HTTPS", cfg.PublicAddress}, {"private gRPC", cfg.PrivateAddress}, {"operations HTTP", cfg.OpsAddress}}
	for _, listener := range cfg.ownerListeners() {
		surfaces = append(surfaces, listenerAddress{listener.name, listener.server.Addr})
	}
	return surfaces
}

type ownerListener struct {
	name   string
	server *http.Server
}

func (cfg Config) ownerListeners() []ownerListener {
	var owners []ownerListener
	if cfg.ACLController != nil {
		owners = append(owners, ownerListener{"ACL API", cfg.ACLController})
	}
	if cfg.Maintenance != nil {
		owners = append(owners, ownerListener{"maintenance HTTPS", cfg.Maintenance})
	}
	if cfg.VaultProjectionAuthority != nil {
		owners = append(owners, ownerListener{"Vault projection authority", cfg.VaultProjectionAuthority})
	}
	if cfg.ImageImportAuthority != nil {
		owners = append(owners, ownerListener{"image import authority", cfg.ImageImportAuthority})
	}
	return owners
}

// Run binds all configured surfaces before serving any. Cancellation first withdraws
// readiness, then drains the APIs and finally closes the operations listener.
func (s *Server) Run(ctx context.Context) error {
	if !s.started.CompareAndSwap(false, true) {
		return errors.New("API server has already run")
	}
	surfaces := s.config.listeners()
	listeners := make([]net.Listener, len(surfaces))
	binder := net.ListenConfig{}
	for i, surface := range surfaces {
		listener, err := binder.Listen(ctx, "tcp", surface.address)
		if err != nil {
			s.private.Stop()
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("could not bind %s listener", surface.name)
		}
		listeners[i] = listener
		defer listener.Close()
	}
	if ctx.Err() != nil {
		s.private.Stop()
		return nil
	}
	return s.serve(ctx, listeners)
}

type listenerResult struct {
	name string
	err  error
}

func (s *Server) serve(ctx context.Context, listeners []net.Listener) error {
	private := &privateListener{Listener: listeners[1], conns: make(map[*privateConn]struct{})}
	results := make(chan listenerResult, len(listeners))
	surfaces := s.config.listeners()
	s.probes.accepting.Store(true)
	go func() { results <- listenerResult{surfaces[0].name, s.public.ServeTLS(listeners[0], "", "")} }()
	go func() { results <- listenerResult{surfaces[1].name, s.private.Serve(private)} }()
	// ServeSurface v1.16.1 waits for context cancellation before returning
	// Serve errors. This process must treat failure of any listener as terminal.
	go func() { results <- listenerResult{surfaces[2].name, s.ops.Serve(listeners[2])} }()
	owners := s.config.ownerListeners()
	for i, owner := range owners {
		go func() { results <- listenerResult{owner.name, owner.server.ServeTLS(listeners[3+i], "", "")} }()
	}
	var failure error
	remaining := len(listeners)
	select {
	case <-ctx.Done():
	case result := <-results:
		failure = fmt.Errorf("%s listener stopped unexpectedly", result.name)
		remaining--
	}
	s.probes.accepting.Store(false)

	drain, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.config.ShutdownTimeout)
	defer cancel()
	s.public.SetKeepAlivesEnabled(false)
	apiDone := make(chan struct{})
	go func() {
		var group sync.WaitGroup
		group.Go(func() { _ = s.public.Shutdown(drain) })
		group.Go(s.private.GracefulStop)
		for _, owner := range owners {
			group.Go(func() { _ = owner.server.Shutdown(drain) })
		}
		group.Wait()
		close(apiDone)
	}()
	select {
	case <-apiDone:
		_ = s.ops.Shutdown(drain)
	case <-drain.Done():
	}
	if drain.Err() != nil {
		_ = s.public.Close()
		private.forceClose()
		_ = s.ops.Close()
		for _, owner := range owners {
			_ = owner.server.Close()
		}
		return errors.Join(failure, ErrShutdownTimeout)
	}
	for range remaining {
		result := <-results
		if result.err != nil && !errors.Is(result.err, http.ErrServerClosed) && !errors.Is(result.err, grpc.ErrServerStopped) {
			failure = errors.Join(failure, fmt.Errorf("%s listener stopped unexpectedly", result.name))
		}
	}
	return failure
}

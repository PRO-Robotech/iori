// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"time"

	"github.com/PRO-Robotech/corelib/validate/nameform"
	"google.golang.org/grpc"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

var (
	ErrSandboxRelayConfig = errors.New("invalid sandbox relay configuration")
	ErrSandboxIdentity    = errors.New("sandbox identity unavailable")
)

const maxParentProvenanceSamples = 4

// SandboxRelayConfig pins one installed application port, container and namespace.
// StreamOrigin and StreamRoots identify the node's TLS CRI streaming service.
type SandboxRelayConfig struct {
	Provenance    PodProvenanceConfig
	Runtime       RuntimeConfig
	StreamOrigin  string
	StreamRoots   *x509.CertPool
	ContainerName string
	Port          uint16
}

type podProvenanceSource interface {
	Get(context.Context, PodProvenanceQuery) (PodProvenance, error)
}

type sandboxRuntimeSource interface {
	Observe(context.Context, Pod, string) (RuntimeIdentity, error)
	Close() error
}

type sandboxPortForwarder interface {
	PortForward(context.Context, *cri.PortForwardRequest, ...grpc.CallOption) (*cri.PortForwardResponse, error)
}

// SandboxRelay opens a connection through the local CRI runtime to an exact
// observed sandbox. Its caller authorizes the route and the individual dispatch
// before opening a connection.
type SandboxRelay struct {
	provenance        podProvenanceSource
	runtime           sandboxRuntimeSource
	forward           sandboxPortForwarder
	origin            url.URL
	roots             *x509.CertPool
	containerName     string
	port              uint16
	timeout           time.Duration
	provenanceTimeout time.Duration
}

func NewSandboxRelay(cfg SandboxRelayConfig) (*SandboxRelay, error) {
	origin, valid := sandboxStreamOrigin(cfg.StreamOrigin)
	if !valid || cfg.StreamRoots == nil || cfg.Port == 0 || !nameform.OK(cfg.ContainerName) {
		return nil, ErrSandboxRelayConfig
	}
	provenance, err := NewPodProvenanceReader(cfg.Provenance)
	if err != nil {
		return nil, ErrSandboxRelayConfig
	}
	runtime, err := NewRuntimeReader(cfg.Runtime)
	if err != nil {
		return nil, ErrSandboxRelayConfig
	}
	return &SandboxRelay{
		provenance: provenance, runtime: runtime, forward: cri.NewRuntimeServiceClient(runtime.connection),
		origin: origin, roots: cfg.StreamRoots.Clone(), containerName: cfg.ContainerName, port: cfg.Port, timeout: cfg.Runtime.Timeout,
		provenanceTimeout: cfg.Provenance.Timeout,
	}, nil
}

func (r *SandboxRelay) Close() error { return r.runtime.Close() }

// Open verifies a persisted Pod and its running container before and after the
// one-shot stream handshake. The returned identity names the sandbox selected
// by the authenticated runtime. The caller owns connection deadlines and close.
func (r *SandboxRelay) Open(ctx context.Context, query PodProvenanceQuery) (net.Conn, RuntimeIdentity, error) {
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	identity, err := r.observe(ctx, query)
	if err != nil {
		return nil, RuntimeIdentity{}, err
	}
	response, err := r.forward.PortForward(ctx, &cri.PortForwardRequest{
		PodSandboxId: identity.SandboxID, Port: []int32{int32(r.port)},
	})
	if err != nil {
		return nil, RuntimeIdentity{}, ErrSandboxStream
	}
	connection, err := dialSandboxStream(ctx, r.origin, r.roots, response.GetUrl(), r.port)
	if err != nil {
		return nil, RuntimeIdentity{}, err
	}
	if err := r.Verify(ctx, query, identity); err != nil {
		_ = connection.Close()
		return nil, RuntimeIdentity{}, err
	}
	return connection, identity, nil
}

// Verify checks that the identity bound to a previous stream still describes
// the same persisted Pod and running sandbox. It opens no port-forward stream.
func (r *SandboxRelay) Verify(ctx context.Context, query PodProvenanceQuery, identity RuntimeIdentity) error {
	if query.ResourceVersion != "" && query.ResourceVersion != identity.ResourceVersion {
		return ErrSandboxIdentity
	}
	query.ResourceVersion = identity.ResourceVersion
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	verified, err := r.observe(ctx, query)
	if err != nil || ctx.Err() != nil || verified != identity {
		return ErrSandboxIdentity
	}
	return nil
}

func (r *SandboxRelay) observe(ctx context.Context, query PodProvenanceQuery) (RuntimeIdentity, error) {
	readCtx, cancel := context.WithTimeout(ctx, r.provenanceTimeout)
	defer cancel()
	provenance, err := r.provenance.Get(readCtx, query)
	// Workload controllers can publish multiple parent updates during one
	// transition. Resample only that conflict within the original budget.
	// After the handshake every sample still pins the original Pod version.
	for sampled := 1; sampled < maxParentProvenanceSamples && err == errParentResourceVersionChanged && readCtx.Err() == nil; sampled++ {
		provenance, err = r.provenance.Get(readCtx, query)
	}
	if err != nil || readCtx.Err() != nil || provenance.Pod.HostNetwork {
		return RuntimeIdentity{}, ErrSandboxIdentity
	}
	identity, err := r.runtime.Observe(ctx, provenance.Pod, r.containerName)
	if err != nil || identity.PodUID != query.UID || !identity.podNetwork || ctx.Err() != nil {
		return RuntimeIdentity{}, ErrSandboxIdentity
	}
	identity.NamespaceUID = provenance.NamespaceUID
	return identity, nil
}

func sandboxStreamOrigin(raw string) (url.URL, bool) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || raw != "https://"+parsed.Host {
		return url.URL{}, false
	}
	host, service, err := net.SplitHostPort(parsed.Host)
	if err != nil {
		return url.URL{}, false
	}
	address, err := netip.ParseAddr(host)
	port, portErr := strconv.ParseUint(service, 10, 16)
	if err != nil || portErr != nil || !address.IsLoopback() || address.Zone() != "" || port == 0 ||
		parsed.Host != net.JoinHostPort(address.String(), strconv.FormatUint(port, 10)) {
		return url.URL{}, false
	}
	return *parsed, true
}

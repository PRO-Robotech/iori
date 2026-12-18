// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package apigrpc serves Iori's private controller API.
package apigrpc

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"strings"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/service"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	maxReceiveSize = 4 << 20
	attemptBudget  = 3 * time.Second
	privateSurface = "private"
)

// ControllerVerifier checks the current controller credential and binds the
// verified Kaname actor and registered controller profile to the TLS leaf.
// A confirmed credential or profile rejection returns access.ErrUnauthenticated.
// An unavailable or inconclusive authority returns an error such as
// access.ErrUnavailable. Verification runs on every RPC.
type ControllerVerifier interface {
	VerifyController(context.Context, *x509.Certificate, string) (access.Actor, error)
}

// Project discovery needs an explicit coordinator capability on the admitted peer.
type assignedProjectDiscoveryVerifier interface {
	VerifyAssignedProjectDiscovery(context.Context, *x509.Certificate, string) (access.Actor, error)
}

var errControllerDiscoveryRefused = errors.New("controller peer may not discover Projects")

// ClosedControllerAdmission rejects private requests before consulting IAM.
type ClosedControllerAdmission struct{}

func (ClosedControllerAdmission) Authenticate(context.Context, string) (access.Actor, error) {
	return access.Actor{}, access.ErrUnauthenticated
}

func (ClosedControllerAdmission) Check(context.Context, access.Actor, string, string) (bool, error) {
	return false, access.ErrUnauthenticated
}

func (ClosedControllerAdmission) VerifyController(context.Context, *x509.Certificate, string) (access.Actor, error) {
	return access.Actor{}, access.ErrUnauthenticated
}

// Server owns the private gRPC services and their HTTP/2 transport.
type Server struct {
	grpc    *grpc.Server
	ingress *privateIngress
}

// New configures the private mTLS server. The handlers own exact permission,
// assignment and operation scope checks under the verified request context.
func New(cert tls.Certificate, clientRoots *x509.CertPool, verifier ControllerVerifier, controller ioriv1.InternalControllerServiceServer, operations operation.OperationServiceServer) (*Server, error) {
	return NewWithAdmission(cert, clientRoots, verifier, controller, operations, nil)
}

// NewWithAdmission allows the serving process to stop admitting new RPCs on
// established connections without interrupting RPCs already admitted.
func NewWithAdmission(cert tls.Certificate, clientRoots *x509.CertPool, verifier ControllerVerifier, controller ioriv1.InternalControllerServiceServer, operations operation.OperationServiceServer, accepting func() bool) (*Server, error) {
	return NewObserved(cert, clientRoots, verifier, controller, operations, accepting, nil)
}

// NewObserved also measures private RPCs with corelib's server latency metrics.
func NewObserved(cert tls.Certificate, clientRoots *x509.CertPool, verifier ControllerVerifier, controller ioriv1.InternalControllerServiceServer, operations operation.OperationServiceServer, accepting func() bool, metrics *grpcsrv.ServerLatency) (*Server, error) {
	return NewObservedWithScopedObservation(cert, clientRoots, verifier, controller, operations, accepting, metrics, nil)
}

// NewObservedWithScopedObservation additionally mounts the private Effect
// observation exchange when supplied by an installed workload slot.
func NewObservedWithScopedObservation(cert tls.Certificate, clientRoots *x509.CertPool, verifier ControllerVerifier,
	controller ioriv1.InternalControllerServiceServer, operations operation.OperationServiceServer, accepting func() bool,
	metrics *grpcsrv.ServerLatency, scoped *ScopedObservationHandler,
) (*Server, error) {
	return NewObservedWithObservationHandlers(cert, clientRoots, verifier, controller, operations, accepting, metrics, scoped, nil)
}

// NewObservedWithObservationHandlers installs purpose-specific observation
// handlers on the private listener before the ordinary gRPC transport.
func NewObservedWithObservationHandlers(cert tls.Certificate, clientRoots *x509.CertPool, verifier ControllerVerifier,
	controller ioriv1.InternalControllerServiceServer, operations operation.OperationServiceServer, accepting func() bool,
	metrics *grpcsrv.ServerLatency, scoped *ScopedObservationHandler, projection *ProjectionMetadataLifecycleHandler,
) (*Server, error) {
	if len(cert.Certificate) == 0 || cert.PrivateKey == nil || clientRoots == nil || clientRoots.Equal(x509.NewCertPool()) {
		return nil, errors.New("private gRPC requires a server certificate and trusted client roots")
	}
	if verifier == nil || controller == nil || operations == nil {
		return nil, errors.New("private gRPC requires a controller verifier and both service handlers")
	}
	if projection != nil && scoped != nil && projectionMetadataPeerOverlap(projection, scoped) {
		return nil, errors.New("projection metadata lifecycle requires peers and OAuth clients distinct from scoped Guard observations")
	}
	observe := metrics.UnaryServerInterceptor(grpcsrv.ListenerInternal)
	server := grpc.NewServer(
		grpc.MaxRecvMsgSize(maxReceiveSize),
		grpc.ForceServerCodecV2(newReportCodec()),
		grpc.StatsHandler(reportIngressLifecycle{}),
		grpc.ChainUnaryInterceptor(observe, admit(verifier, accepting)),
	)
	ioriv1.RegisterInternalControllerServiceServer(server, controller)
	operation.RegisterOperationServiceServer(server, operations)
	ingress := newReportIngress(server, cert, clientRoots, observe, accepting, scoped, projection)
	return &Server{grpc: server, ingress: ingress}, nil
}

func projectionMetadataPeerOverlap(projection *ProjectionMetadataLifecycleHandler, scoped *ScopedObservationHandler) bool {
	metadataClients := make(map[string]bool, len(projection.peers)+len(projection.owners))
	for _, peer := range projection.peers {
		metadataClients[peer.profile.ClientID] = true
	}
	for _, peer := range projection.owners {
		if peer.profile.ClientID != "" {
			metadataClients[peer.profile.ClientID] = true
		}
	}
	overlapsURI := func(uri string) bool {
		_, lifecycle := projection.peers[uri]
		_, participant := projection.owners[uri]
		return lifecycle || participant
	}
	for _, peers := range []map[string]scopedObservationPeer{scoped.peers, scoped.guards, scoped.projections.peers} {
		for uri, peer := range peers {
			if overlapsURI(uri) || metadataClients[peer.profile.ClientID] {
				return true
			}
		}
	}
	for _, peers := range scoped.metadataPeers {
		for uri := range peers {
			if overlapsURI(uri) {
				return true
			}
		}
	}
	for key := range projection.keys {
		if _, overlap := scoped.metadataPins[key]; overlap {
			return true
		}
		if _, overlap := scoped.projections.pins[key]; overlap {
			return true
		}
	}
	return false
}

// Serve accepts private gRPC connections on the supplied listener.
func (s *Server) Serve(listener net.Listener) error { return s.ingress.serve(listener) }

// GracefulStop waits for in-flight requests before shutting down.
func (s *Server) GracefulStop() {
	s.ingress.stopAccepting()
	s.ingress.handshakes.Wait()
	// The HTTP server owns GOAWAY. grpc.ServeHTTP's per-request transport
	// implements Drain by closing the request, so drain HTTP/2 first.
	_ = s.ingress.Shutdown(context.Background())
	s.grpc.GracefulStop()
}

// Stop terminates the private server.
func (s *Server) Stop() {
	s.ingress.stopAccepting()
	_ = s.ingress.Close()
	s.grpc.Stop()
}

func admit(verifier ControllerVerifier, accepting func() bool) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		requestID := uuid.NewString()
		if err := grpc.SetHeader(ctx, metadata.Pairs("x-request-id", requestID)); err != nil {
			return nil, logGetTargetFailure(info.FullMethod, targetFailureHeader, nil, apierror.Internal())
		}
		if accepting != nil && !accepting() {
			return nil, logGetTargetFailure(info.FullMethod, targetFailureAccepting, nil, apierror.Dependency())
		}
		ctx, cancel := context.WithTimeout(ctx, attemptBudget)
		defer cancel()

		cert := verifiedLeaf(ctx)
		if cert == nil || !cert.NotAfter.After(time.Now()) {
			return nil, logGetTargetFailure(info.FullMethod, targetFailureVerify, nil, apierror.Authentication())
		}
		incoming, _ := metadata.FromIncomingContext(ctx)
		bearer := bearerToken(incoming.Get("authorization"))
		if bearer == "" {
			return nil, logGetTargetFailure(info.FullMethod, targetFailureVerify, nil, apierror.Authentication())
		}
		ctx = metadata.NewIncomingContext(access.WithTraceID(ctx, requestID), nil)
		verify := verifier.VerifyController
		if info.FullMethod == ioriv1.InternalControllerService_ListAssignedProjects_FullMethodName {
			discovery, ok := verifier.(assignedProjectDiscoveryVerifier)
			if !ok {
				return nil, apierror.Authentication()
			}
			verify = discovery.VerifyAssignedProjectDiscovery
		}
		actor, err := verify(ctx, cert, bearer)
		if errors.Is(err, errControllerDiscoveryRefused) {
			denied := apierror.Detail(codes.PermissionDenied, "FORBIDDEN_ACTION", "controller peer cannot discover Projects", "verify_access", false)
			return nil, logGetTargetFailure(info.FullMethod, targetFailureVerify, err, denied)
		}
		if errors.Is(err, access.ErrUnauthenticated) {
			return nil, logGetTargetFailure(info.FullMethod, targetFailureVerify, err, apierror.Authentication())
		}
		if ctx.Err() != nil {
			return nil, logGetTargetFailure(info.FullMethod, targetFailureBeforeDeadline, err, apierror.Dependency())
		}
		if err != nil || actor.SubjectID == "" || actor.ClientID == "" || actor.ExpiresAt.IsZero() {
			return nil, logGetTargetFailure(info.FullMethod, targetFailureVerify, err, apierror.Dependency())
		}
		kind, id, _ := strings.Cut(actor.SubjectID, ":")
		expiresAt := actor.ExpiresAt
		if cert.NotAfter.Before(expiresAt) {
			expiresAt = cert.NotAfter
		}
		if kind != "service_account" || id == "" || !expiresAt.After(time.Now()) {
			return nil, logGetTargetFailure(info.FullMethod, targetFailureVerify, nil, apierror.Authentication())
		}

		message, ok := req.(proto.Message)
		if !ok || hasUnknownFields(message.ProtoReflect()) {
			invalid := apierror.Detail(codes.InvalidArgument, "INVALID_BODY", "request contains unknown protobuf fields", "fix_input", false)
			return nil, logGetTargetFailure(info.FullMethod, targetFailureRequest, nil, invalid)
		}
		var key string
		switch info.FullMethod {
		case ioriv1.InternalControllerService_ReportAssignmentBarrier_FullMethodName, ioriv1.InternalControllerService_ReportStatus_FullMethodName:
			values := incoming.Get("idempotency-key")
			if len(values) > 1 {
				return nil, apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/idempotencyKey", "FORMAT", "provide a single idempotency key")
			}
			if len(values) == 1 {
				key = values[0]
			}
		}
		admitted, release := context.WithDeadline(ctx, expiresAt)
		defer release()
		if admitted.Err() != nil {
			return nil, logGetTargetFailure(info.FullMethod, targetFailureBeforeDeadline, nil, apierror.Dependency())
		}
		response, err := handler(service.WithAttempt(admitted, actor, requestID, key, privateSurface), req)
		if err != nil {
			return nil, logGetTargetFailure(info.FullMethod, targetFailureHandler, err, handlerError(err))
		}
		if !expiresAt.After(time.Now()) {
			return nil, logGetTargetFailure(info.FullMethod, targetFailureAfterDeadline, nil, apierror.Authentication())
		}
		if admitted.Err() != nil {
			return nil, logGetTargetFailure(info.FullMethod, targetFailureAfterDeadline, nil, apierror.Dependency())
		}
		return response, nil
	}
}

func verifiedLeaf(ctx context.Context) *x509.Certificate {
	remote, ok := peer.FromContext(ctx)
	if !ok || remote == nil {
		return nil
	}
	info, ok := remote.AuthInfo.(credentials.TLSInfo)
	if !ok || len(info.State.VerifiedChains) == 0 || len(info.State.VerifiedChains[0]) == 0 {
		return nil
	}
	return info.State.VerifiedChains[0][0]
}

func bearerToken(values []string) string {
	if len(values) != 1 {
		return ""
	}
	scheme, token, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || strings.ContainsAny(token, " \t\r\n,") {
		return ""
	}
	return token
}

func handlerError(err error) error {
	classified := apierror.Exposed(err)
	switch {
	case status.Code(classified) == codes.Unavailable:
		return apierror.Dependency()
	case errors.Is(err, access.ErrUnauthenticated):
		return apierror.Authentication()
	case errors.Is(err, access.ErrUnavailable), errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return apierror.Dependency()
	}
	switch status.Code(cmp.Or(classified, err)) {
	case codes.Unauthenticated:
		return apierror.Authentication()
	case codes.Unavailable, codes.DeadlineExceeded, codes.Canceled:
		return apierror.Dependency()
	}
	if classified != nil {
		return classified
	}
	return apierror.Internal()
}

func hasUnknownFields(message protoreflect.Message) bool {
	if len(message.GetUnknown()) > 0 {
		return true
	}
	unknown := false
	message.Range(func(field protoreflect.FieldDescriptor, value protoreflect.Value) bool {
		switch {
		case field.IsMap():
			if field.MapValue().Message() != nil {
				value.Map().Range(func(_ protoreflect.MapKey, entry protoreflect.Value) bool {
					unknown = hasUnknownFields(entry.Message())
					return !unknown
				})
			}
		case field.IsList() && field.Message() != nil:
			list := value.List()
			for i := 0; i < list.Len() && !unknown; i++ {
				unknown = hasUnknownFields(list.Get(i).Message())
			}
		case field.Message() != nil:
			unknown = hasUnknownFields(value.Message())
		}
		return !unknown
	})
	return unknown
}

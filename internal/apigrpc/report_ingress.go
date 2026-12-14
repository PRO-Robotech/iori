// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apigrpc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/stats"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/apierror"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	maxConcurrentReports  = 16
	grpcMessageHeaderSize = 5
)

type reportIngress struct {
	next               http.Handler
	observe            grpc.UnaryServerInterceptor
	accepting          func() bool
	slots              chan struct{}
	scoped             *ScopedObservationHandler
	projectionMetadata *ProjectionMetadataLifecycleHandler
}

func newReportIngress(next http.Handler, cert tls.Certificate, roots *x509.CertPool, observe grpc.UnaryServerInterceptor,
	accepting func() bool, scoped *ScopedObservationHandler, projectionMetadata *ProjectionMetadataLifecycleHandler,
) *privateIngress {
	protocols := new(http.Protocols)
	protocols.SetHTTP2(true)
	ingress := &privateIngress{pending: make(map[net.Conn]struct{})}
	ingress.Server = &http.Server{
		Handler: &reportIngress{next: next, observe: observe, accepting: accepting,
			slots: make(chan struct{}, maxConcurrentReports), scoped: scoped, projectionMetadata: projectionMetadata},
		Protocols: protocols,
		HTTP2: &http.HTTP2Config{
			MaxReadFrameSize:              16 << 10,
			MaxReceiveBufferPerConnection: 2 << 20,
			MaxReceiveBufferPerStream:     512 << 10,
		},
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			ClientCAs:    roots.Clone(),
			ClientAuth:   tls.RequireAndVerifyClientCert,
			MinVersion:   tls.VersionTLS12,
		},
		ReadHeaderTimeout: 120 * time.Second,
		MaxHeaderBytes:    16 << 20,
		ErrorLog:          log.New(io.Discard, "", 0),
		ConnState:         ingress.handshakeState,
	}
	return ingress
}

func (i *reportIngress) ServeHTTP(w http.ResponseWriter, request *http.Request) {
	if reservesProjectionMetadataLifecyclePath(request) {
		if i.projectionMetadata == nil {
			observationFailure(w, http.StatusNotFound)
			return
		}
		if i.accepting != nil && !i.accepting() {
			observationFailure(w, http.StatusServiceUnavailable)
			return
		}
		i.projectionMetadata.ServeHTTP(w, request)
		return
	}
	if i.projectionMetadata != nil && i.projectionMetadata.ReservesPeer(request.TLS) {
		w.Header().Set("X-Request-Id", uuid.NewString())
		writeIngressStatus(w, status.Convert(apierror.Authentication()))
		return
	}
	if i.scoped != nil && scopedObservationPath(request.RequestURI) {
		if i.accepting != nil && !i.accepting() {
			observationFailure(w, http.StatusServiceUnavailable)
			return
		}
		i.scoped.ServeHTTP(w, request)
		return
	}
	if i.scoped != nil && i.scoped.metadataPeerKey(request.TLS) {
		w.Header().Set("X-Request-Id", uuid.NewString())
		writeIngressStatus(w, status.Convert(apierror.Authentication()))
		return
	}
	ctx := request.Context()
	if isReportRequest(request) {
		if expiredGRPCTimeout(request.Header.Get("Grpc-Timeout")) {
			writeIngressStatus(w, status.New(codes.DeadlineExceeded, context.DeadlineExceeded.Error()))
			return
		}
		if i.accepting != nil && !i.accepting() {
			i.reject(w, request)
			return
		}
		select {
		case i.slots <- struct{}{}:
			lease := &reportIngressLease{slots: i.slots, deadline: time.Now().Add(attemptBudget)}
			lease.owners.Store(1)
			defer lease.release()
			ctx = context.WithValue(ctx, reportIngressKey{}, lease)
		default:
			i.reject(w, request)
			return
		}
	}
	r := request.WithContext(ctx)
	if raw := request.RequestURI; raw != request.URL.Path {
		// The native gRPC transport dispatches the raw HTTP/2 :path.
		url := *request.URL
		url.Path = raw
		r.URL = &url
	}
	// The HTTP handler transport reads ahead of the gRPC parser. Expose one
	// frame so it cannot buffer trailing data or an oversize frame's body.
	r.Body = &grpcUnaryBody{ReadCloser: request.Body}
	i.next.ServeHTTP(w, r)
}

func isReportRequest(r *http.Request) bool {
	switch r.RequestURI {
	case ioriv1.InternalControllerService_ReportStatus_FullMethodName, ioriv1.InternalControllerService_ReportAssignmentBarrier_FullMethodName:
	default:
		return false
	}
	if r.Method != http.MethodPost || r.ProtoMajor != 2 {
		return false
	}
	const grpcContentType = "application/grpc"
	suffix, isGRPC := strings.CutPrefix(r.Header.Get("Content-Type"), grpcContentType)
	return isGRPC && (suffix == "" || suffix[0] == '+' || suffix[0] == ';')
}

// Zero is already expired at ingress. Testing it here keeps a buffered body
// from racing the receive deadline before grpc-go's handler has started.
func expiredGRPCTimeout(value string) bool {
	return len(value) >= 2 && len(value) <= 9 && strings.ContainsRune("HMSmun", rune(value[len(value)-1])) &&
		strings.Trim(value[:len(value)-1], "0") == ""
}

type grpcUnaryBody struct {
	io.ReadCloser
	prefix    [grpcMessageHeaderSize]byte
	prefixLen int
	remaining int
}

func (b *grpcUnaryBody) Read(data []byte) (int, error) {
	if b.prefixLen < len(b.prefix) {
		n, err := b.ReadCloser.Read(data[:min(len(data), len(b.prefix)-b.prefixLen)])
		copy(b.prefix[b.prefixLen:], data[:n])
		b.prefixLen += n
		if b.prefixLen == len(b.prefix) {
			if size := binary.BigEndian.Uint32(b.prefix[1:]); size <= maxReceiveSize {
				b.remaining = int(size)
			}
			// Leave the original size in the prefix so gRPC can return its
			// standard RESOURCE_EXHAUSTED before asking for the body.
		}
		return n, err
	}
	if b.remaining == 0 {
		return 0, io.EOF
	}
	n, err := b.ReadCloser.Read(data[:min(len(data), b.remaining)])
	b.remaining -= n
	return n, err
}

func (i *reportIngress) reject(w http.ResponseWriter, request *http.Request) {
	info := &grpc.UnaryServerInfo{FullMethod: request.RequestURI}
	_, err := i.observe(request.Context(), nil, info, func(context.Context, any) (any, error) {
		return nil, apierror.Dependency()
	})
	w.Header().Set("X-Request-Id", uuid.NewString())
	writeIngressStatus(w, status.Convert(err))
}

func writeIngressStatus(w http.ResponseWriter, failure *status.Status) {
	headers := w.Header()
	headers.Set("Content-Type", "application/grpc")
	headers.Set("Grpc-Status", strconv.Itoa(int(failure.Code())))
	headers.Set("Grpc-Message", failure.Message())
	if result := failure.Proto(); len(result.GetDetails()) != 0 {
		details, _ := proto.Marshal(result)
		headers.Set("Grpc-Status-Details-Bin", base64.RawStdEncoding.EncodeToString(details))
	}
	w.WriteHeader(http.StatusOK)
}

type reportIngressKey struct{}

type reportIngressLease struct {
	slots    chan struct{}
	deadline time.Time
	owners   atomic.Int32
	cancel   context.CancelFunc
}

func (l *reportIngressLease) release() {
	if l.owners.Add(-1) == 0 {
		<-l.slots
	}
}

type reportIngressLifecycle struct{}

func (reportIngressLifecycle) TagConn(ctx context.Context, _ *stats.ConnTagInfo) context.Context {
	if lease, ok := ctx.Value(reportIngressKey{}).(*reportIngressLease); ok {
		// grpc-go v1.83.2 calls TagConn synchronously from ServeHTTP before
		// starting its reader and dispatching this registered unary method.
		// Keep the slot until both the body reader and the RPC have stopped.
		lease.owners.Add(1)
		ctx, lease.cancel = context.WithDeadline(ctx, lease.deadline)
	}
	return ctx
}

func (reportIngressLifecycle) HandleConn(ctx context.Context, event stats.ConnStats) {
	if _, ok := event.(*stats.ConnEnd); ok {
		if lease, ok := ctx.Value(reportIngressKey{}).(*reportIngressLease); ok {
			lease.cancel()
		}
	}
}

func (reportIngressLifecycle) TagRPC(ctx context.Context, _ *stats.RPCTagInfo) context.Context {
	return ctx
}

func (reportIngressLifecycle) HandleRPC(ctx context.Context, event stats.RPCStats) {
	if _, ok := event.(*stats.End); ok {
		if lease, ok := ctx.Value(reportIngressKey{}).(*reportIngressLease); ok {
			lease.release()
		}
	}
}

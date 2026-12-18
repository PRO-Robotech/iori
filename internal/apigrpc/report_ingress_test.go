// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apigrpc

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/net/http2"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/stats"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/apierror"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestGRPCUnaryBodyExposesOnlyFirstPermittedFrame(t *testing.T) {
	for _, item := range []struct {
		declared uint32
		length   int
	}{
		{declared: 0, length: grpcMessageHeaderSize},
		{declared: 4, length: grpcMessageHeaderSize + 4},
		{declared: maxReceiveSize + 1, length: grpcMessageHeaderSize},
	} {
		sent := append(grpcFramePrefix(item.declared), bytes.Repeat([]byte{7}, 16)...)
		reader := bytes.NewReader(sent)
		body := &grpcUnaryBody{ReadCloser: io.NopCloser(reader)}
		got, err := io.ReadAll(body)
		if err != nil || !bytes.Equal(got, sent[:item.length]) || reader.Len() != len(sent)-item.length {
			t.Fatalf("size %d exposed %d bytes with %d still unread: %v", item.declared, len(got), reader.Len(), err)
		}
	}
}

func TestPrivateReportIngressWindowAndOversizePrefix(t *testing.T) {
	fixture := newReportListener(t, reportController{})
	config := fixture.tls.Clone()
	config.NextProtos = []string{"h2"}
	dialer := &net.Dialer{Timeout: time.Second}
	wire, err := tls.DialWithDialer(dialer, "tcp", fixture.address, config)
	if err != nil {
		t.Fatal(err)
	}
	defer wire.Close()
	if err := wire.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(wire, http2.ClientPreface); err != nil {
		t.Fatal(err)
	}
	framer := http2.NewFramer(wire, wire)
	if err := framer.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	frame, err := framer.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	settings, ok := frame.(*http2.SettingsFrame)
	if !ok || settings.IsAck() {
		t.Fatalf("first HTTP/2 frame was %T, want server SETTINGS", frame)
	}
	if value, ok := settings.Value(http2.SettingInitialWindowSize); !ok || value != 512<<10 {
		t.Fatalf("HTTP/2 receive window = %d, want 512 KiB", value)
	}
	if err := framer.WriteSettingsAck(); err != nil {
		t.Fatal(err)
	}

	body, input := io.Pipe()
	defer input.Close()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+fixture.address+ioriMethodReportStatus, body)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/grpc")
	transport := &http.Transport{TLSClientConfig: fixture.tls.Clone(), ForceAttemptHTTP2: true}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: time.Second}
	go func() { _, _ = input.Write(grpcFramePrefix(maxReceiveSize + 1)) }()
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_, readErr := io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	if readErr != nil || response.Trailer.Get("Grpc-Status") != "8" {
		t.Fatalf("oversize frame prefix returned %v with read error %v", response.Trailer, readErr)
	}
	fixture.waitForSlots(t, 0)
	// The first connection has completed the HTTP/2 preface and never sent
	// an RPC. It should no longer count as a handshake during graceful stop.
	finished := make(chan struct{})
	go func() {
		fixture.server.GracefulStop()
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(3 * time.Second):
		t.Fatal("prefaced idle HTTP/2 connection prevented graceful stop")
	}
}

func grpcFramePrefix(size uint32) []byte {
	return binary.BigEndian.AppendUint32([]byte{0}, size)
}

func TestReportIngressRetainsCapacityUntilDecodeAndReceiveComplete(t *testing.T) {
	for _, receiveFirst := range []bool{true, false} {
		slots := make(chan struct{}, 1)
		slots <- struct{}{}
		lease := &reportIngressLease{slots: slots, deadline: time.Now().Add(attemptBudget)}
		lease.owners.Store(1)
		lifecycle := reportIngressLifecycle{}
		ctx := lifecycle.TagConn(context.WithValue(t.Context(), reportIngressKey{}, lease), nil)
		endReceive := func() {
			lifecycle.HandleConn(ctx, &stats.ConnEnd{})
			lease.release()
		}
		endRPC := func() { lifecycle.HandleRPC(ctx, &stats.End{}) }
		first, second := endReceive, endRPC
		if !receiveFirst {
			first, second = second, first
		}
		first()
		if len(slots) != 1 {
			t.Fatalf("report slot released after only one completion, receive first = %t", receiveFirst)
		}
		second()
		if len(slots) != 0 || ctx.Err() != context.Canceled {
			t.Fatal("completed request retained the reservation or its timer")
		}
	}
}

func TestPrivateReportIngress(t *testing.T) {
	t.Run("overload before reading and cancellation during receive", func(t *testing.T) {
		fixture := newReportListener(t, reportController{})
		first, second := fixture.dial(t), fixture.dial(t)
		ctx, cancel := context.WithCancel(reportContext(t))
		defer cancel()
		openReport(t, first, ctx, ioriMethodReportStatus)
		occupyReports(t, first, maxConcurrentReports-1)
		fixture.waitForSlots(t, maxConcurrentReports)

		for _, method := range []string{ioriMethodReportStatus, ioriMethodReportBarrier} {
			assertOverloadedReport(t, second, method)
		}
		fixture.checkOverloadMetrics(t)
		controller := ioriv1.NewInternalControllerServiceClient(second)
		ctx = reportContext(t)
		if _, err := controller.ListTargets(ctx, &ioriv1.ListTargetsRequest{}); err != nil {
			t.Fatal(err)
		}
		if _, err := controller.GetTarget(ctx, &ioriv1.GetTargetRequest{}); err != nil {
			t.Fatal(err)
		}
		operations := operation.NewOperationServiceClient(second)
		if _, err := operations.Get(ctx, &operation.GetOperationRequest{}); err != nil {
			t.Fatal(err)
		}
		assertStatus(t, cancelOperation(ctx, operations), codes.Unauthenticated, "AUTHN_REQUIRED")

		cancel()
		awaitReportCapacity(t, second)
	})

	t.Run("protobuf decode failure releases report capacity", func(t *testing.T) {
		fixture := newReportListener(t, reportController{})
		first, second := fixture.dial(t), fixture.dial(t)
		broken := openReport(t, first, reportContext(t), ioriMethodReportBarrier, grpc.ForceCodec(malformedReportCodec{}))
		occupyReports(t, first, maxConcurrentReports-1)
		fixture.waitForSlots(t, maxConcurrentReports)
		assertOverloadedReport(t, second, ioriMethodReportStatus)
		if err := broken.SendMsg(&ioriv1.ReportAssignmentBarrierRequest{}); err != nil {
			t.Fatal(err)
		}
		if err := broken.RecvMsg(&operation.Operation{}); status.Code(err) != codes.Internal {
			t.Fatalf("malformed protobuf returned %v", err)
		}
		awaitReportCapacity(t, second)
	})

	t.Run("client cancellation retains capacity until handler exits", func(t *testing.T) {
		started, release := make(chan struct{}), make(chan struct{})
		defer close(release)
		fixture := newReportListener(t, reportController{started: started, release: release})
		first, second := fixture.dial(t), fixture.dial(t)
		occupyReports(t, first, maxConcurrentReports-1)
		fixture.waitForSlots(t, maxConcurrentReports-1)
		ctx, cancel := context.WithCancel(reportContext(t))
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, err := ioriv1.NewInternalControllerServiceClient(first).ReportStatus(ctx, &ioriv1.ReportStatusRequest{EnvironmentId: "hold"})
			done <- err
		}()
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("report handler did not start")
		}
		cancel()
		select {
		case err := <-done:
			if status.Code(err) != codes.Canceled {
				t.Fatalf("client cancellation returned %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("canceled client did not return")
		}
		assertOverloadedReport(t, second, ioriMethodReportBarrier)
		release <- struct{}{}
		awaitReportCapacity(t, second)
	})
}

func TestPrivateReportIngressTimeoutAndDrain(t *testing.T) {
	fixture := newReportListener(t, reportController{})
	conn := fixture.dial(t)
	stream := openReport(t, conn, reportContext(t), ioriMethodReportStatus)
	fixture.waitForSlots(t, 1)
	shutdown := make(chan struct{})
	go func() {
		fixture.server.GracefulStop()
		close(shutdown)
	}()
	done := make(chan error, 1)
	go func() { done <- stream.RecvMsg(&operation.Operation{}) }()
	timeout := time.NewTimer(attemptBudget + time.Second)
	defer timeout.Stop()
	select {
	case err := <-done:
		if status.Code(err) != codes.DeadlineExceeded {
			t.Fatalf("incomplete report returned %v", err)
		}
	case <-timeout.C:
		t.Fatal("receive ignored the server's attempt deadline")
	}
	select {
	case <-shutdown:
	case <-time.After(time.Second):
		t.Fatal("graceful stop did not finish after the receive deadline")
	}
}

func TestPrivateReportIngressTransportFailures(t *testing.T) {
	fixture := newReportListener(t, reportController{})
	services := fixture.server.grpc.GetServiceInfo()
	for _, desc := range []grpc.ServiceDesc{ioriv1.InternalControllerService_ServiceDesc, operation.OperationService_ServiceDesc} {
		methods := services[desc.ServiceName].Methods
		if len(methods) != len(desc.Methods) {
			t.Fatalf("%s registered %d methods, want %d", desc.ServiceName, len(methods), len(desc.Methods))
		}
		for _, method := range methods {
			if method.IsClientStream || method.IsServerStream {
				t.Fatalf("%s.%s is not unary", desc.ServiceName, method.Name)
			}
		}
	}
	transport := &http.Transport{TLSClientConfig: fixture.tls.Clone(), ForceAttemptHTTP2: true}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: time.Second}
	for _, item := range []struct {
		method, timeout, grpcCode string
		httpCode                  int
		body                      []byte
	}{
		{ioriMethodReportStatus, "not-a-timeout", "", http.StatusBadRequest, nil},
		{ioriMethodReportStatus, "0n", "4", http.StatusOK, grpcFramePrefix(0)},
		{"/kacho.cloud.iori.v1.InternalControllerService/Report%53tatus", "1S", "12", http.StatusOK, grpcFramePrefix(0)},
	} {
		for range maxConcurrentReports + 1 {
			request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+fixture.address+item.method, bytes.NewReader(item.body))
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Content-Type", "application/grpc")
			request.Header.Set("Grpc-Timeout", item.timeout)
			response, err := client.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			_, readErr := io.Copy(io.Discard, response.Body)
			_ = response.Body.Close()
			if readErr != nil || response.ProtoMajor != 2 || response.StatusCode != item.httpCode {
				t.Fatalf("transport returned %s over %s with read error %v", response.Status, response.Proto, readErr)
			}
			grpcCode := response.Header.Get("Grpc-Status")
			if grpcCode == "" {
				grpcCode = response.Trailer.Get("Grpc-Status")
			}
			if grpcCode != item.grpcCode {
				t.Fatalf("%s with timeout %q returned gRPC %q, want %q", item.method, item.timeout, grpcCode, item.grpcCode)
			}
		}
		fixture.waitForSlots(t, 0)
	}
	conn := fixture.dial(t)
	noCertificate := fixture.tls.Clone()
	noCertificate.Certificates = nil
	ctx := reportContext(t)
	_, err := ioriv1.NewInternalControllerServiceClient(privateClient(t, fixture.address, credentials.NewTLS(noCertificate))).ReportStatus(ctx, &ioriv1.ReportStatusRequest{})
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("report without a TLS client identity reached the server: %v", err)
	}
	controller := ioriv1.NewInternalControllerServiceClient(conn)
	_, err = controller.ReportStatus(metadata.NewOutgoingContext(t.Context(), metadata.Pairs("authorization", "Bearer revoked")), &ioriv1.ReportStatusRequest{})
	assertStatus(t, err, codes.Unauthenticated, "AUTHN_REQUIRED")
	var header metadata.MD
	res, err := controller.ReportAssignmentBarrier(ctx, &ioriv1.ReportAssignmentBarrierRequest{}, grpc.Header(&header))
	if err != nil || res.GetId() != "barrier" {
		t.Fatalf("valid barrier failed: %v, %v", res, err)
	}
	requestIDFrom(t, header)
}

func TestPrivateReportIngressPreservesClientDeadline(t *testing.T) {
	fixture := newReportListener(t, reportController{})
	transport := &http.Transport{TLSClientConfig: fixture.tls.Clone(), ForceAttemptHTTP2: true}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: time.Second}
	body, input := io.Pipe()
	defer input.Close()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+fixture.address+ioriMethodReportBarrier, body)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/grpc")
	request.Header.Set("Grpc-Timeout", "60m")
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("server ignored the shorter client timeout: %v", err)
	}
	_, readErr := io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	if readErr != nil || response.Trailer.Get("Grpc-Status") != "4" {
		t.Fatalf("declared client timeout returned %v with read error %v", response.Trailer, readErr)
	}
	fixture.waitForSlots(t, 0)
}

const (
	ioriMethodReportStatus  = ioriv1.InternalControllerService_ReportStatus_FullMethodName
	ioriMethodReportBarrier = ioriv1.InternalControllerService_ReportAssignmentBarrier_FullMethodName
)

type reportListener struct {
	server   *Server
	address  string
	tls      *tls.Config
	registry *prometheus.Registry
}

func newReportListener(t *testing.T, controller ioriv1.InternalControllerServiceServer) reportListener {
	t.Helper()
	ca := issueCertificate(t, 1, nil, 0)
	serverCert := issueCertificate(t, 2, &ca, x509.ExtKeyUsageServerAuth)
	clientCert := issueCertificate(t, 3, &ca, x509.ExtKeyUsageClientAuth)
	roots := x509.NewCertPool()
	roots.AddCert(ca.Leaf)
	registry := prometheus.NewRegistry()
	metrics, err := grpcsrv.NewServerLatency(registry)
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewObserved(serverCert, roots, testVerifier{certificate: clientCert.Leaf}, controller, testOperations{}, nil, metrics)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		if err := <-done; err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			t.Error(err)
		}
	})
	return reportListener{server: server, address: listener.Addr().String(), registry: registry, tls: &tls.Config{
		RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{clientCert},
	}}
}

func (f reportListener) waitForSlots(t *testing.T, want int) {
	t.Helper()
	slots := f.server.ingress.Handler.(*reportIngress).slots
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for len(slots) != want {
		select {
		case <-ctx.Done():
			t.Fatalf("report slots in use = %d, want %d", len(slots), want)
		case <-ticker.C:
		}
	}
}

func (f reportListener) checkOverloadMetrics(t *testing.T) {
	t.Helper()
	metrics, err := f.registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	var matched int
	for _, family := range metrics {
		if family.GetName() != "kacho_grpc_server_handled_total" {
			continue
		}
		for _, metric := range family.GetMetric() {
			labels := make(map[string]string)
			for _, label := range metric.GetLabel() {
				labels[label.GetName()] = label.GetValue()
			}
			method := labels["grpc_method"]
			if labels["grpc_code"] == "Unavailable" && (method == "ReportStatus" || method == "ReportAssignmentBarrier") {
				if value := metric.GetCounter().GetValue(); value != 1 {
					t.Fatalf("%s reported %v overloaded requests", method, value)
				}
				matched++
			}
		}
	}
	if matched != 2 {
		t.Fatalf("metrics counted overloaded requests for %d report methods, want 2", matched)
	}
}

func (f reportListener) dial(t *testing.T) *grpc.ClientConn {
	return privateClient(t, f.address, credentials.NewTLS(f.tls.Clone()))
}

func reportContext(t *testing.T) context.Context {
	return metadata.NewOutgoingContext(t.Context(), metadata.Pairs("authorization", "Bearer active"))
}

func openReport(t *testing.T, conn *grpc.ClientConn, ctx context.Context, method string, options ...grpc.CallOption) grpc.ClientStream {
	t.Helper()
	stream, err := conn.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true}, method, options...)
	if err != nil {
		t.Fatal(err)
	}
	return stream
}

func occupyReports(t *testing.T, conn *grpc.ClientConn, count int) {
	t.Helper()
	methods := [...]string{ioriMethodReportStatus, ioriMethodReportBarrier}
	for index := range count {
		openReport(t, conn, reportContext(t), methods[index%len(methods)])
	}
}

func assertOverloadedReport(t *testing.T, conn *grpc.ClientConn, method string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(reportContext(t), time.Second)
	defer cancel()
	stream := openReport(t, conn, ctx, method)
	if err := stream.RecvMsg(&operation.Operation{}); !isReportOverload(err) {
		t.Fatalf("%s did not reject a saturated request before receiving its body: %v", method, err)
	}
	header, err := stream.Header()
	if err != nil {
		t.Fatal(err)
	}
	if len(header) == 0 {
		header = stream.Trailer()
	}
	requestIDFrom(t, header)
}

func isReportOverload(err error) bool {
	return proto.Equal(status.Convert(err).Proto(), status.Convert(apierror.Dependency()).Proto())
}

func awaitReportCapacity(t *testing.T, conn *grpc.ClientConn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(reportContext(t), time.Second)
	defer cancel()
	controller := ioriv1.NewInternalControllerServiceClient(conn)
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		res, err := controller.ReportStatus(ctx, &ioriv1.ReportStatusRequest{})
		if err == nil && res.GetId() == "status" {
			return
		}
		if !isReportOverload(err) {
			t.Fatalf("report capacity did not recover: %v, %v", res, err)
		}
		select {
		case <-ctx.Done():
			t.Fatal("report capacity remained exhausted")
		case <-ticker.C:
		}
	}
}

type reportController struct {
	testController
	started chan<- struct{}
	release <-chan struct{}
}

func (reportController) GetTarget(context.Context, *ioriv1.GetTargetRequest) (*ioriv1.ControllerTarget, error) {
	return &ioriv1.ControllerTarget{}, nil
}

func (reportController) ReportAssignmentBarrier(context.Context, *ioriv1.ReportAssignmentBarrierRequest) (*operation.Operation, error) {
	return &operation.Operation{Id: "barrier", Done: true}, nil
}

func (c reportController) ReportStatus(ctx context.Context, request *ioriv1.ReportStatusRequest) (*operation.Operation, error) {
	if request.GetEnvironmentId() == "hold" {
		close(c.started)
		<-c.release
	}
	return c.testController.ReportStatus(ctx, request)
}

type malformedReportCodec struct{}

func (malformedReportCodec) Name() string                { return "proto" }
func (malformedReportCodec) Marshal(any) ([]byte, error) { return []byte{0xff}, nil }
func (malformedReportCodec) Unmarshal([]byte, any) error {
	return errors.New("unexpected response to malformed request")
}

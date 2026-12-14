// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apigrpc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apierror"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestPrivateListener(t *testing.T) {
	ca := issueCertificate(t, 1, nil, 0)
	serverCert := issueCertificate(t, 2, &ca, x509.ExtKeyUsageServerAuth)
	controllerCert := issueCertificate(t, 3, &ca, x509.ExtKeyUsageClientAuth)
	unregisteredCert := issueCertificate(t, 4, &ca, x509.ExtKeyUsageClientAuth)
	foreignCA := issueCertificate(t, 5, nil, 0)
	foreignCert := issueCertificate(t, 6, &foreignCA, x509.ExtKeyUsageClientAuth)
	roots := x509.NewCertPool()
	roots.AddCert(ca.Leaf)

	server, err := New(serverCert, roots, testVerifier{certificate: controllerCert.Leaf}, testController{}, testOperations{})
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		if err := <-done; err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			t.Error(err)
		}
	})

	clientTLS := func(cert *tls.Certificate) credentials.TransportCredentials {
		config := &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12}
		if cert != nil {
			config.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return cert, nil }
		}
		return credentials.NewTLS(config)
	}
	activeClient := privateClient(t, address, clientTLS(&controllerCert))
	controller := ioriv1.NewInternalControllerServiceClient(activeClient)
	trusted := metadata.Pairs("authorization", "Bearer active", "x-request-id", "caller-controlled", "x-subject-id", "user:forged")
	active := metadata.NewOutgoingContext(t.Context(), trusted)

	var first metadata.MD
	response, err := controller.ListTargets(active, &ioriv1.ListTargetsRequest{ProjectId: "authorized"}, grpc.Header(&first))
	if err != nil || response.GetNextPageToken() != "accepted" {
		t.Fatalf("controller RPC: %v, %v", response, err)
	}
	firstID := requestIDFrom(t, first)
	var second metadata.MD
	operations := operation.NewOperationServiceClient(activeClient)
	if _, err := operations.Get(active, &operation.GetOperationRequest{}, grpc.Header(&second)); err != nil {
		t.Fatal(err)
	}
	if firstID == requestIDFrom(t, second) {
		t.Fatal("two attempts returned the same request ID")
	}
	assertStatus(t, cancelOperation(active, operations), codes.Unauthenticated, "AUTHN_REQUIRED")

	for _, method := range []string{
		ioriv1.ApplicationService_Get_FullMethodName,
		ioriv1.EnvironmentService_Get_FullMethodName,
		"/grpc.reflection.v1.ServerReflection/ServerReflectionInfo",
		"/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo",
	} {
		err := activeClient.Invoke(active, method, &ioriv1.GetApplicationRequest{}, &ioriv1.Application{})
		if code := status.Code(err); code != codes.Unimplemented {
			t.Errorf("method %s reached through private transport: %v", method, err)
		}
	}

	for _, tc := range []struct {
		name  string
		creds credentials.TransportCredentials
	}{
		{"plaintext", insecure.NewCredentials()},
		{"missing client certificate", clientTLS(nil)},
		{"untrusted client certificate", clientTLS(&foreignCert)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := ioriv1.NewInternalControllerServiceClient(privateClient(t, address, tc.creds))
			_, err := client.ListTargets(active, &ioriv1.ListTargetsRequest{ProjectId: "authorized"})
			if status.Code(err) != codes.Unavailable {
				t.Fatalf("TLS failure: %v", err)
			}
		})
	}

	for _, tc := range []struct {
		name   string
		peer   *tls.Certificate
		values []string
		code   codes.Code
		reason string
	}{
		{"unregistered certificate", &unregisteredCert, []string{"Bearer active"}, codes.Unauthenticated, "AUTHN_REQUIRED"},
		{"missing bearer", &controllerCert, nil, codes.Unauthenticated, "AUTHN_REQUIRED"},
		{"duplicate bearer", &controllerCert, []string{"Bearer active", "Bearer active"}, codes.Unauthenticated, "AUTHN_REQUIRED"},
		{"revoked bearer", &controllerCert, []string{"Bearer revoked"}, codes.Unauthenticated, "AUTHN_REQUIRED"},
		{"authority unavailable", &controllerCert, []string{"Bearer unavailable"}, codes.Unavailable, "DEPENDENCY_UNAVAILABLE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := ioriv1.NewInternalControllerServiceClient(privateClient(t, address, clientTLS(tc.peer)))
			ctx := metadata.NewOutgoingContext(t.Context(), metadata.MD{"authorization": tc.values})
			var header metadata.MD
			_, err := client.ListTargets(ctx, &ioriv1.ListTargetsRequest{ProjectId: "authorized"}, grpc.Header(&header))
			assertStatus(t, err, tc.code, tc.reason)
			requestIDFrom(t, header)
		})
	}

	unknown := protowire.AppendVarint(protowire.AppendTag(nil, 12345, protowire.VarintType), 1)
	request := &ioriv1.ListTargetsRequest{ProjectId: "authorized"}
	request.ProtoReflect().SetUnknown(unknown)
	_, err = controller.ListTargets(active, request)
	assertStatus(t, err, codes.InvalidArgument, "INVALID_BODY")
	stamp := &timestamppb.Timestamp{}
	stamp.ProtoReflect().SetUnknown(unknown)
	_, err = controller.ReportStatus(active, &ioriv1.ReportStatusRequest{Report: &ioriv1.StatusReport{ObservedAt: stamp}})
	assertStatus(t, err, codes.InvalidArgument, "INVALID_BODY")

	statusReport := &ioriv1.ReportStatusRequest{Report: &ioriv1.StatusReport{}}
	for range maxStatusMessages + 1 {
		statusReport.Report.Components = append(statusReport.Report.Components, &ioriv1.ComponentObservation{})
	}
	var rejected metadata.MD
	_, err = controller.ReportStatus(active, statusReport, grpc.Header(&rejected))
	assertStatus(t, err, codes.InvalidArgument, "INVALID_BODY")
	requestIDFrom(t, rejected)

	revoked := metadata.AppendToOutgoingContext(t.Context(), "authorization", "Bearer revoked")
	_, err = controller.ReportStatus(revoked, statusReport)
	assertStatus(t, err, codes.Unauthenticated, "AUTHN_REQUIRED")

	barrier := &ioriv1.ReportAssignmentBarrierRequest{Barrier: &ioriv1.BarrierRequest{}}
	for range maxBarrierProofs + 1 {
		barrier.Barrier.Proofs = append(barrier.Barrier.Proofs, &ioriv1.FenceProof{})
	}
	_, err = controller.ReportAssignmentBarrier(active, barrier)
	assertStatus(t, err, codes.InvalidArgument, "INVALID_BODY")

	for _, delta := range []int{0, 1} {
		// At this length a string field adds one tag byte and a four-byte size.
		request := &ioriv1.ReportStatusRequest{EnvironmentId: strings.Repeat("e", (4<<20)-5+delta)}
		if proto.Size(request) != (4<<20)+delta {
			t.Fatal("protobuf size fixture is incorrect")
		}
		_, err := controller.ReportStatus(active, request)
		if delta == 0 && err != nil || delta == 1 && status.Code(err) != codes.ResourceExhausted {
			t.Errorf("gRPC limit delta %d: %v", delta, err)
		}
	}
}

func TestPrivateListenerKeepsBackendCredentialFailureUnavailable(t *testing.T) {
	err := apierror.DependencyFor(apierror.SourceWALAuthority, access.ErrUnauthenticated)
	got := status.Convert(handlerError(err))
	if !proto.Equal(got.Proto(), status.Convert(apierror.Dependency()).Proto()) {
		t.Fatalf("backend credential failure returned %s, want canonical dependency failure", got.Code())
	}
	if code := status.Code(handlerError(access.ErrUnauthenticated)); code != codes.Unauthenticated {
		t.Fatalf("ordinary caller credential rejection returned %s", code)
	}
}

func TestPrivateHandlerExposesOnlyClassifiedErrors(t *testing.T) {
	const backend = "backend probe detail (SQLSTATE 53100)"
	foreign, err := status.New(codes.NotFound, backend).WithDetails(&errdetails.ErrorInfo{
		Domain: apierror.Domain, Reason: "TARGET_NOT_FOUND", Metadata: map[string]string{"private": backend},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		err, want error
	}{
		{"foreign domain lookalike", foreign.Err(), apierror.Internal()},
		{"wrapped classified error", fmt.Errorf("%s: %w", backend, apierror.NotFound()), apierror.NotFound()},
		{"bare backend unavailable", status.Error(codes.Unavailable, backend), apierror.Dependency()},
		{"unattributed backend credential failure", apierror.DependencyFor("", access.ErrUnauthenticated), apierror.Dependency()},
		{"bare backend deadline", status.Error(codes.DeadlineExceeded, backend), apierror.Dependency()},
		{"bare backend cancellation", status.Error(codes.Canceled, backend), apierror.Dependency()},
		{"wrapped quota retry", fmt.Errorf("%s: %w", backend, apierror.RateLimited(time.Second)), apierror.RateLimited(time.Second)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, want := status.Convert(handlerError(tc.err)), status.Convert(tc.want)
			actualDetails, expectedDetails := got.Details(), want.Details()
			if got.Code() != want.Code() || got.Message() != want.Message() || len(actualDetails) != len(expectedDetails) {
				t.Fatalf("got %v, want %v", got.Proto(), want.Proto())
			}
			for i, detail := range expectedDetails {
				expected, wantProto := detail.(proto.Message)
				actual, gotProto := actualDetails[i].(proto.Message)
				if !wantProto || !gotProto || !proto.Equal(actual, expected) {
					t.Fatalf("detail %d = %v, want %v", i, actualDetails[i], detail)
				}
			}
		})
	}
}

func TestPrivateListenerRequiresConfiguration(t *testing.T) {
	if _, err := New(tls.Certificate{}, x509.NewCertPool(), testVerifier{}, testController{}, testOperations{}); err == nil {
		t.Fatal("private listener accepted missing server identity and client roots")
	}
	ca := issueCertificate(t, 1, nil, 0)
	serverCert := issueCertificate(t, 2, &ca, x509.ExtKeyUsageServerAuth)
	roots := x509.NewCertPool()
	roots.AddCert(ca.Leaf)
	if _, err := New(serverCert, roots, nil, testController{}, testOperations{}); err == nil {
		t.Fatal("private listener accepted a missing credential verifier")
	}
}

func privateClient(t *testing.T, address string, creds credentials.TransportCredentials) *grpc.ClientConn {
	t.Helper()
	conn, err := grpc.NewClient("passthrough:///"+address, grpc.WithTransportCredentials(creds))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func assertStatus(t *testing.T, err error, code codes.Code, reason string) {
	t.Helper()
	result := status.Convert(err)
	details := result.Details()
	if result.Code() != code || len(details) != 1 {
		t.Fatalf("status: %v, details=%v, want %s with one ErrorInfo", result.Code(), details, code)
	}
	info, ok := details[0].(*errdetails.ErrorInfo)
	if !ok || info.GetReason() != reason || info.GetDomain() != "iori.kacho.cloud" {
		t.Fatalf("unexpected error detail: %v, want %s", details[0], reason)
	}
	if code == codes.Unauthenticated && (result.Message() != "authentication failed" || len(info.GetMetadata()) != 0) {
		t.Fatalf("authentication failure leaked details: %v", result)
	}
}

func requestIDFrom(t *testing.T, md metadata.MD) string {
	t.Helper()
	ids := md.Get("x-request-id")
	if len(ids) != 1 || ids[0] == "" || ids[0] == "caller-controlled" || len(md.Get("www-authenticate")) != 0 {
		t.Fatalf("unexpected response metadata: %v", md)
	}
	return ids[0]
}

type testVerifier struct{ certificate *x509.Certificate }

func (v testVerifier) VerifyController(ctx context.Context, cert *x509.Certificate, bearer string) (access.Actor, error) {
	if md, _ := metadata.FromIncomingContext(ctx); len(md) != 0 {
		return access.Actor{}, errors.New("raw request metadata reached the verifier")
	}
	if bearer == "unavailable" {
		return access.Actor{}, errors.New("authority private detail")
	}
	if !cert.Equal(v.certificate) || bearer != "active" {
		return access.Actor{}, access.ErrUnauthenticated
	}
	return access.Actor{SubjectID: "service_account:controller", ClientID: "key", ExpiresAt: time.Now().Add(time.Minute)}, nil
}

type testController struct {
	ioriv1.UnimplementedInternalControllerServiceServer
}

func (testController) ListTargets(ctx context.Context, _ *ioriv1.ListTargetsRequest) (*ioriv1.ListTargetsResponse, error) {
	if md, _ := metadata.FromIncomingContext(ctx); len(md) != 0 {
		return nil, errors.New("raw request metadata reached the handler")
	}
	return &ioriv1.ListTargetsResponse{NextPageToken: proto.String("accepted")}, nil
}

func (testController) ReportStatus(context.Context, *ioriv1.ReportStatusRequest) (*operation.Operation, error) {
	return &operation.Operation{Id: "status", Done: true}, nil
}

type testOperations struct {
	operation.UnimplementedOperationServiceServer
}

func (testOperations) Get(context.Context, *operation.GetOperationRequest) (*operation.Operation, error) {
	return &operation.Operation{Id: "get", Done: true}, nil
}

func (testOperations) Cancel(context.Context, *operation.CancelOperationRequest) (*operation.Operation, error) {
	return nil, access.ErrUnauthenticated
}

func cancelOperation(ctx context.Context, operations operation.OperationServiceClient) error {
	_, err := operations.Cancel(ctx, &operation.CancelOperationRequest{})
	return err
}

func issueCertificate(t *testing.T, serial int64, ca *tls.Certificate, usage x509.ExtKeyUsage, identities ...*url.URL) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "fixture"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true, URIs: identities,
	}
	parent, signer := &cert, key
	if ca == nil {
		cert.IsCA = true
		cert.KeyUsage |= x509.KeyUsageCertSign
	} else {
		parent, signer = ca.Leaf, ca.PrivateKey.(*ecdsa.PrivateKey)
		cert.ExtKeyUsage = []x509.ExtKeyUsage{usage}
		if usage == x509.ExtKeyUsageServerAuth {
			cert.DNSNames = []string{"localhost"}
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, &cert, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

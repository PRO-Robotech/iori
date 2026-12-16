// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package maintenancehttp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/google/uuid"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/service"
)

const (
	callerURI = "spiffe://maintenance.test/caller"
	otherURI  = "spiffe://maintenance.test/neighbor"
	validBody = `{"environmentId":"ien-test","intentId":"ior-test","reason":"incident_stop","ticketId":"INC-1"}`
	validKey  = "stable-retry-key"
)

var allowedBinding = Binding{CallerURI: callerURI, SubjectID: "user:operator", ClientID: "iori-admin"}

type closeFunc func(context.Context, string, string, service.VaultIntentCloseInput) (*operation.Operation, error)

func (f closeFunc) CloseIntent(ctx context.Context, bearer, id string, input service.VaultIntentCloseInput) (*operation.Operation, error) {
	return f(ctx, bearer, id, input)
}

func TestCloseOverMutualTLS(t *testing.T) {
	contour := testContour(t)
	other := testContour(t)
	payload, err := anypb.New(wrapperspb.String("closed"))
	if err != nil {
		t.Fatal(err)
	}
	want := &operation.Operation{Id: "ior-result", Done: true, Result: &operation.Operation_Response{Response: payload}}
	calls := make(chan string, 4)
	close := closeFunc(func(ctx context.Context, bearer, requestID string, input service.VaultIntentCloseInput) (*operation.Operation, error) {
		calls <- requestID
		if input != (service.VaultIntentCloseInput{EnvironmentID: "ien-test", IntentID: "ior-test", Reason: "incident_stop", TicketID: "INC-1", IdempotencyKey: validKey}) {
			t.Errorf("unexpected input %+v", input)
		}
		actor := access.Actor{SubjectID: allowedBinding.SubjectID, ClientID: allowedBinding.ClientID}
		switch bearer {
		case "wrong-subject":
			actor.SubjectID = "user:neighbor"
		case "wrong-client":
			actor.ClientID = "other-client"
		case "original-operator":
		default:
			t.Errorf("unexpected operator bearer %q", bearer)
		}
		expiry, err := contour.AdmitVaultIntentClose(ctx, actor, input.EnvironmentID, input.IntentID)
		if err != nil {
			return nil, apierror.Authentication()
		}
		if !expiry.After(time.Now()) {
			t.Error("admitted an expired credential")
		}
		for _, changed := range []struct {
			instance *Contour
			ctx      context.Context
			env      string
			intent   string
		}{
			{contour, context.Background(), input.EnvironmentID, input.IntentID},
			{contour, ctx, "other-environment", input.IntentID},
			{contour, ctx, input.EnvironmentID, "other-intent"},
			{other, ctx, input.EnvironmentID, input.IntentID},
		} {
			if _, err := changed.instance.AdmitVaultIntentClose(changed.ctx, actor, changed.env, changed.intent); !errors.Is(err, access.ErrUnauthenticated) {
				t.Error("accepted an unbound context, Environment, or intent")
			}
		}
		return want, nil
	})
	ca, key, roots := newCA(t)
	expires := time.Now().Add(time.Hour)
	good := issueClient(t, ca, key, expires, callerURI)
	neighbor := issueClient(t, ca, key, expires, otherURI)
	multiURI := issueClient(t, ca, key, expires, callerURI, otherURI)
	escapedURI := issueClient(t, ca, key, expires, "spiffe://maintenance.test/calle%72")
	server := httptest.NewUnstartedServer(testHandler(t, contour, close))
	server.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	t.Cleanup(server.Close)
	noCertRequest := closeRequest(t, server.URL+ClosePath, validBody)
	if res, err := server.Client().Do(noCertRequest); err == nil {
		res.Body.Close()
		t.Fatalf("HTTPS accepted a connection without a client certificate: status %d", res.StatusCode)
	}

	seenIDs := make(map[string]bool)
	for _, tc := range []struct {
		name   string
		cert   tls.Certificate
		bearer string
		status int
		calls  bool
	}{
		{"accepted", good, "original-operator", http.StatusOK, true},
		{"accepted retry", good, "original-operator", http.StatusOK, true},
		{"neighbor certificate", neighbor, "original-operator", http.StatusUnauthorized, false},
		{"multiple URI SANs", multiURI, "original-operator", http.StatusUnauthorized, false},
		{"noncanonical raw URI", escapedURI, "original-operator", http.StatusUnauthorized, false},
		{"wrong original subject", good, "wrong-subject", http.StatusUnauthorized, true},
		{"wrong original client", good, "wrong-client", http.StatusUnauthorized, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			transport := server.Client().Transport.(*http.Transport).Clone()
			transport.TLSClientConfig.Certificates = []tls.Certificate{tc.cert}
			t.Cleanup(transport.CloseIdleConnections)
			client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
			req := closeRequest(t, server.URL+ClosePath, validBody)
			req.Header.Set("Authorization", "Bearer "+tc.bearer)
			req.Header.Set("X-Request-ID", "client-request-id")
			req.Header.Set("X-Forwarded-Client-Cert", "URI="+callerURI)
			res, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			body, err := io.ReadAll(res.Body)
			if err != nil {
				t.Fatal(err)
			}
			assertHTTP(t, res, body, tc.status)
			requestID := res.Header.Get("X-Request-ID")
			if id, err := uuid.Parse(requestID); err != nil || id.Version() != 4 || id.String() != requestID {
				t.Fatalf("invalid generated request ID %q", requestID)
			}
			if seenIDs[requestID] {
				t.Fatalf("reused request ID %q", requestID)
			}
			seenIDs[requestID] = true
			select {
			case calledID := <-calls:
				if !tc.calls || calledID != requestID {
					t.Fatalf("unexpected call with request ID %q", calledID)
				}
			default:
				if tc.calls {
					t.Fatal("request did not reach service")
				}
			}
			if tc.status == http.StatusOK {
				got := new(operation.Operation)
				if err := protojson.Unmarshal(body, got); err != nil || !proto.Equal(got, want) {
					t.Fatalf("operation = %s, decode error = %v", body, err)
				}
			} else {
				assertReason(t, body, "AUTHN_REQUIRED")
			}
		})
	}
}

func TestCloseRejectsAmbiguousRequests(t *testing.T) {
	contour := testContour(t)
	ca, issuer, _ := newCA(t)
	good := issueClient(t, ca, issuer, time.Now().Add(time.Hour), callerURI)
	state := &tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{good.Leaf}, VerifiedChains: [][]*x509.Certificate{{good.Leaf, ca}}}
	handler := testHandler(t, contour, closeFunc(func(context.Context, string, string, service.VaultIntentCloseInput) (*operation.Operation, error) {
		t.Error("invalid request reached service")
		return nil, apierror.Internal()
	}))
	for _, tc := range []struct {
		name   string
		body   string
		change func(*http.Request)
		status int
		reason string
	}{
		{"unknown route", validBody, func(r *http.Request) { r.URL.Path += "/" }, 404, "TARGET_NOT_FOUND"},
		{"other method", validBody, func(r *http.Request) { r.Method = http.MethodGet }, 404, "TARGET_NOT_FOUND"},
		{"plaintext", validBody, func(r *http.Request) { r.TLS = nil }, 401, "AUTHN_REQUIRED"},
		{"unverified leaf", validBody, func(r *http.Request) {
			r.TLS = &tls.ConnectionState{HandshakeComplete: true, PeerCertificates: state.PeerCertificates}
		}, 401, "AUTHN_REQUIRED"},
		{"query", validBody, func(r *http.Request) { r.URL.RawQuery = "env=bad" }, 400, "BAD_REQUEST"},
		{"empty query", validBody, func(r *http.Request) { r.URL.ForceQuery = true }, 400, "BAD_REQUEST"},
		{"encoded path", validBody, func(r *http.Request) { r.URL.RawPath = "/v1/vault-intents%3Aclose" }, 400, "BAD_REQUEST"},
		{"method override", validBody, func(r *http.Request) { r.Header.Set("X-HTTP-Method-Override", "DELETE") }, 400, "BAD_REQUEST"},
		{"no operator", validBody, func(r *http.Request) { r.Header.Del("Authorization") }, 401, "AUTHN_REQUIRED"},
		{"duplicate operator", validBody, func(r *http.Request) { r.Header.Add("Authorization", "Bearer second") }, 401, "AUTHN_REQUIRED"},
		{"comma joined operator", validBody, func(r *http.Request) { r.Header.Set("Authorization", "Bearer first,second") }, 401, "AUTHN_REQUIRED"},
		{"empty operator", validBody, func(r *http.Request) { r.Header.Set("Authorization", "Bearer ") }, 401, "AUTHN_REQUIRED"},
		{"no key", validBody, func(r *http.Request) { r.Header.Del("Idempotency-Key") }, 400, "BAD_REQUEST"},
		{"duplicate key", validBody, func(r *http.Request) { r.Header.Add("Idempotency-Key", validKey) }, 400, "BAD_REQUEST"},
		{"comma joined key", validBody, func(r *http.Request) { r.Header.Set("Idempotency-Key", validKey+","+validKey) }, 400, "BAD_REQUEST"},
		{"compression", validBody, func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }, 415, "UNSUPPORTED_MEDIA_TYPE"},
		{"wrong content type", validBody, func(r *http.Request) { r.Header.Set("Content-Type", "text/json") }, 415, "UNSUPPORTED_MEDIA_TYPE"},
		{"duplicate content type", validBody, func(r *http.Request) { r.Header.Add("Content-Type", "application/json") }, 415, "UNSUPPORTED_MEDIA_TYPE"},
		{"extra media parameter", validBody, func(r *http.Request) { r.Header.Set("Content-Type", "application/json; foo=bar") }, 415, "UNSUPPORTED_MEDIA_TYPE"},
		{"too big", validBody + strings.Repeat(" ", 10<<10), nil, 413, "PAYLOAD_TOO_LARGE"},
		{"missing field", `{"environmentId":"ien-test","intentId":"ior-test","reason":"incident_stop"}`, nil, 400, "INVALID_BODY"},
		{"extra field", validBody[:len(validBody)-1] + `,"actor":"operator"}`, nil, 400, "INVALID_BODY"},
		{"different case", strings.Replace(validBody, "environmentId", "EnvironmentId", 1), nil, 400, "INVALID_BODY"},
		{"duplicate field", validBody[:len(validBody)-1] + `,"ticketId":"INC-1"}`, nil, 400, "INVALID_BODY"},
		{"escaped duplicate field", validBody[:len(validBody)-1] + `,"\u0074icketId":"INC-1"}`, nil, 400, "INVALID_BODY"},
		{"null", strings.Replace(validBody, `"INC-1"`, `null`, 1), nil, 400, "INVALID_BODY"},
		{"non-string", strings.Replace(validBody, `"INC-1"`, `1`, 1), nil, 400, "INVALID_BODY"},
		{"invalid UTF-8", strings.Replace(validBody, "INC-1", "\xFF", 1), nil, 400, "INVALID_BODY"},
		{"array", `[` + validBody + `]`, nil, 400, "INVALID_BODY"},
		{"trailing JSON", validBody + ` {}`, nil, 400, "INVALID_BODY"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := closeRequest(t, "https://maintenance.test"+ClosePath, tc.body)
			req.TLS = state
			if tc.change != nil {
				tc.change(req)
			}
			res := httptest.NewRecorder()
			handler.ServeHTTP(res, req)
			assertHTTP(t, res.Result(), res.Body.Bytes(), tc.status)
			assertReason(t, res.Body.Bytes(), tc.reason)
		})
	}
}

func TestCloseRejectsExpiredVerifiedChain(t *testing.T) {
	contour := testContour(t)
	ca, key, _ := newCA(t)
	leaf := issueClient(t, ca, key, time.Now().Add(time.Hour), callerURI).Leaf
	staleChainCA := *ca
	staleChainCA.NotAfter = time.Now().Add(-time.Minute)
	state := &tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf, &staleChainCA}}}
	handler := testHandler(t, contour, closeFunc(func(context.Context, string, string, service.VaultIntentCloseInput) (*operation.Operation, error) {
		t.Error("expired credential reached service")
		return nil, apierror.Internal()
	}))
	req := closeRequest(t, "https://maintenance.test"+ClosePath, validBody)
	req.TLS = state
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	assertHTTP(t, res.Result(), res.Body.Bytes(), 401)
}

func TestContourRequiresExplicitBinding(t *testing.T) {
	for _, bindings := range [][]Binding{
		nil,
		{{CallerURI: callerURI, SubjectID: "user:operator"}},
		{{CallerURI: callerURI, ClientID: "iori-admin"}},
		{{CallerURI: callerURI, SubjectID: "operator", ClientID: "iori-admin"}},
		{{CallerURI: callerURI + "#", SubjectID: "user:operator", ClientID: "iori-admin"}},
		{allowedBinding, allowedBinding},
	} {
		if _, err := NewContour(bindings); err == nil {
			t.Fatalf("accepted invalid bindings: %+v", bindings)
		}
	}
}

func TestUserContourRequiresExactOperatorTrust(t *testing.T) {
	for _, domain := range []string{"", "*.maintenance.test", "Maintenance.test", "maintenance.test.",
		"maintenance..test", "maintenance.test:10443", "maintenance.test/path", strings.Repeat("a", 64) + ".test"} {
		if _, err := NewUserContour(domain, "oic-0123456789abcdefg"); err == nil {
			t.Errorf("accepted an invalid operator trust domain %q", domain)
		}
	}
	if _, err := NewUserContour("maintenance.test", ""); err == nil {
		t.Fatal("accepted a trust domain without an enrolled primary client")
	}
}

func TestUserContourBindsVerifiedCertificateToOriginalActor(t *testing.T) {
	const (
		operatorID      = "usr0123456789abcdefg"
		otherOperatorID = "usr1123456789abcdefg"
		clientID        = "oic-0123456789abcdefg"
		uriPrefix       = "spiffe://maintenance.test/iori/maintenance/users/"
		uri             = uriPrefix + operatorID
	)
	contour, err := NewUserContour("maintenance.test", clientID)
	if err != nil {
		t.Fatal(err)
	}
	ca, key, roots := newCA(t)
	otherCA, otherKey, _ := newCA(t)
	expiry := time.Now().Add(time.Hour)
	operator := access.Actor{SubjectID: "user:" + operatorID, ClientID: clientID}
	wrongSubject, wrongClient, serviceAccount := operator, operator, operator
	wrongSubject.SubjectID = "user:" + otherOperatorID
	wrongClient.ClientID = "oic-1123456789abcdefg"
	serviceAccount.SubjectID = "service_account:" + operatorID
	for _, tc := range []struct {
		name  string
		cert  *x509.Certificate
		actor access.Actor
		want  bool
	}{
		{"same user", issueClient(t, ca, key, expiry, uri).Leaf, operator, true},
		{"other user certificate", issueClient(t, ca, key, expiry, uriPrefix+otherOperatorID).Leaf, operator, false},
		{"other user token", issueClient(t, ca, key, expiry, uri).Leaf, wrongSubject, false},
		{"other OAuth client", issueClient(t, ca, key, expiry, uri).Leaf, wrongClient, false},
		{"service account", issueClient(t, ca, key, expiry, uri).Leaf, serviceAccount, false},
		{"foreign trust domain", issueClient(t, ca, key, expiry, strings.Replace(uri, "maintenance.test", "other.test", 1)).Leaf, operator, false},
		{"foreign client CA", issueClient(t, otherCA, otherKey, expiry, uri).Leaf, operator, false},
		{"ambiguous identity", issueClient(t, ca, key, expiry, uri, uriPrefix+otherOperatorID).Leaf, operator, false},
		{"escaped user ID", issueClient(t, ca, key, expiry, uriPrefix+"%75"+operatorID[1:]).Leaf, operator, false},
		{"noncanonical user ID", issueClient(t, ca, key, expiry, uriPrefix+"operator").Leaf, operator, false},
		{"extra path segment", issueClient(t, ca, key, expiry, uri+"/other").Leaf, operator, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verified, _ := tc.cert.Verify(x509.VerifyOptions{
				Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			})
			peer, ok := contour.authenticate(&tls.ConnectionState{
				HandshakeComplete: true, PeerCertificates: []*x509.Certificate{tc.cert}, VerifiedChains: verified,
			}, time.Now())
			if ok {
				peer.environmentID, peer.intentID = "ien-test", "ior-test"
				ctx := context.WithValue(t.Context(), credentialKey{}, peer)
				_, err := contour.AdmitVaultIntentClose(ctx, tc.actor, peer.environmentID, peer.intentID)
				ok = err == nil
			}
			if ok != tc.want {
				t.Fatalf("operator admitted = %t, want %t", ok, tc.want)
			}
		})
	}
}

func testContour(t *testing.T) *Contour {
	t.Helper()
	contour, err := NewContour([]Binding{allowedBinding})
	if err != nil {
		t.Fatal(err)
	}
	return contour
}

func testHandler(t *testing.T, contour *Contour, closer closeFunc) http.Handler {
	t.Helper()
	handler, err := contour.Handler(closer)
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func closeRequest(t *testing.T, endpoint, body string) *http.Request {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, endpoint, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json; charset=UTF-8")
	request.Header.Set("Authorization", "Bearer original-operator")
	request.Header.Set("Idempotency-Key", validKey)
	return request
}

func assertHTTP(t *testing.T, res *http.Response, body []byte, want int) {
	t.Helper()
	if res.StatusCode != want || res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("response = %d headers=%v body=%s, expected status %d", res.StatusCode, res.Header, body, want)
	}
}

func assertReason(t *testing.T, body []byte, want string) {
	t.Helper()
	var status statuspb.Status
	if err := protojson.Unmarshal(body, &status); err != nil {
		t.Fatalf("invalid error response %s: %v", body, err)
	}
	for _, detail := range status.Details {
		var info errdetails.ErrorInfo
		if detail.UnmarshalTo(&info) == nil && info.GetDomain() == apierror.Domain && info.GetReason() == want {
			return
		}
	}
	t.Fatalf("expected %s in error response %s", want, body)
}

func TestMaintenanceErrorDoesNotExposeBackendStatus(t *testing.T) {
	const backend = "backend probe detail (SQLSTATE 53100)"
	forged, err := status.New(codes.Internal, backend).WithDetails(&errdetails.ErrorInfo{
		Domain: apierror.Domain, Reason: "INTERNAL",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		err, want error
		httpCode  int
	}{
		{"foreign domain lookalike", forged.Err(), apierror.Internal(), http.StatusInternalServerError},
		{"wrapped classified error", fmt.Errorf("%s: %w", backend, apierror.NotFound()), apierror.NotFound(), http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			writeError(recorder, tc.err)
			var got statuspb.Status
			if err := protojson.Unmarshal(recorder.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			want := status.Convert(tc.want)
			if recorder.Code != tc.httpCode || codes.Code(got.GetCode()) != want.Code() ||
				got.GetMessage() != want.Message() || len(got.GetDetails()) != 1 {
				t.Fatalf("HTTP %d with response %s", recorder.Code, recorder.Body)
			}
			info := new(errdetails.ErrorInfo)
			if err := got.GetDetails()[0].UnmarshalTo(info); err != nil || !proto.Equal(info, want.Details()[0].(*errdetails.ErrorInfo)) {
				t.Fatalf("unexpected detail %v in response %s", info, recorder.Body)
			}
		})
	}
}

func newCA(t *testing.T) (*x509.Certificate, ed25519.PrivateKey, *x509.CertPool) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "maintenance test CA"},
		NotBefore: now.Add(-2 * time.Hour), NotAfter: now.Add(2 * time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	ca = issueCertificate(t, ca, ca, pub, key)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return ca, key, roots
}

func issueClient(t *testing.T, ca *x509.Certificate, issuer ed25519.PrivateKey, expiry time.Time, names ...string) tls.Certificate {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{NotBefore: expiry.Add(-2 * time.Hour), NotAfter: expiry,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	for _, name := range names {
		uri, err := url.Parse(name)
		if err != nil {
			t.Fatal(err)
		}
		leaf.URIs = append(leaf.URIs, uri)
	}
	cert := issueCertificate(t, leaf, ca, pub, issuer)
	return tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key, Leaf: cert}
}

func issueCertificate(t *testing.T, template, ca *x509.Certificate, pub ed25519.PublicKey, key ed25519.PrivateKey) *x509.Certificate {
	t.Helper()
	raw, err := x509.CreateCertificate(rand.Reader, template, ca, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package referencemeta

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/service"
)

func TestRouteOwnerClientMutualTLSAndFreshAuthorization(t *testing.T) {
	fixture := newTLSFixture(t)
	declaration, clientCert := databaseOwnerTestRole(t, fixture, ioriIdentity, DatabaseDeclarationRole)
	peer := RouteOwnerPeer{URI: declaration.URI, SPKISHA256: declaration.SPKISHA256}
	actor := testActor()
	queries := make([]service.RouteQuery, maxRouteItems)
	for i := range queries {
		queries[i] = testRoute()
		queries[i].RouteID = fmt.Sprintf("route-%d", i)
	}
	var order atomic.Int32
	handler, err := NewRouteOwnerHandler(RouteOwnerConfig{
		InstallationID: testInstallation, Peers: []RouteOwnerPeer{peer},
		AuthorizeSubject: func(ctx context.Context, subject, object, relation string) (bool, error) {
			stage := order.Add(1)
			if stage != 2 && stage != 4 {
				t.Errorf("subject authorization at stage %d", stage)
			}
			deadline, ok := ctx.Deadline()
			if !ok || deadline.After(actor.ExpiresAt) || subject != actor.SubjectID ||
				object != "iori_environment:"+testAddress.EnvironmentID || relation != "v_writespec" {
				t.Error("authorization did not check the exact original subject and Environment")
			}
			return true, nil
		},
		Probe: func(_ context.Context, request RouteRequest) ([]RouteProbeResult, error) {
			if order.Add(1) != 3 || request.Peer != peer || request.Actor != actor ||
				request.InstallationID != testInstallation || request.RequestID == "" || !slices.Equal(request.Queries, queries) {
				t.Error("route probe did not receive the enrolled peer and exact original request")
			}
			results := make([]RouteProbeResult, len(request.Queries))
			for i, query := range request.Queries {
				results[i] = RouteProbeResult{Query: query, State: RouteAdmitted}
			}
			results[len(results)-1].State = RouteRejected
			return results, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	config := fixture.serve(t, ownerIdentity, handler.ServeHTTP)
	config.ClientCertificate = clientCert
	client, err := NewRoutes(testInstallation, config, verifierFunc(func(_ context.Context, checked access.Actor) error {
		stage := order.Add(1)
		if (stage != 1 && stage != 5) || checked != actor {
			t.Error("original credential was not revalidated before transport and after confirmation")
		}
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	results, err := client.CheckRoutes(t.Context(), actor, queries)
	if err != nil || len(results) != len(queries) || order.Load() != 5 {
		t.Fatalf("existing client could not read the owner batch: %v, %d results, stage %d", err, len(results), order.Load())
	}
	for i, result := range results {
		admitted := i < len(queries)-1
		if result.Query != queries[i] || result.Available != admitted || result.HTTPS != admitted || result.WebCompatible != admitted {
			t.Errorf("result %d did not preserve the exact query and decision", i)
		}
	}
}

func TestRouteOwnerFailsClosedWithoutRouteDisclosure(t *testing.T) {
	fixture := newTLSFixture(t)
	peer, connection := routeOwnerTestPeer(t, fixture, ioriIdentity)
	actor := testActor()
	for _, tc := range []struct {
		name      string
		authorize []string
		probe     string
		account   string
		expired   bool
		want      string
	}{
		{name: "initial IAM deny", authorize: []string{missingOrMismatch}, want: missingOrMismatch},
		{name: "other account", account: "account-2", want: missingOrMismatch},
		{name: "expired actor", expired: true, want: actorUnauthenticated},
		{name: "proven actor rejection", authorize: []string{actorUnauthenticated}, want: actorUnauthenticated},
		{name: "IAM failure", authorize: []string{unavailable}, want: unavailable},
		{name: "revoked during read", authorize: []string{"", missingOrMismatch}, probe: confirmed, want: missingOrMismatch},
		{name: "credential rejected during read", authorize: []string{"", actorUnauthenticated}, probe: confirmed, want: actorUnauthenticated},
		{name: "IAM failed during final check", authorize: []string{"", unavailable}, probe: confirmed, want: unavailable},
		{name: "uncertain evidence", authorize: []string{""}, probe: unavailable, want: unavailable},
		{name: "wrong echoed route version", authorize: []string{""}, probe: "wrong-query", want: unavailable},
		{name: "missing batch result", authorize: []string{""}, probe: "short-batch", want: unavailable},
		{name: "invalid probe state", authorize: []string{""}, probe: "invalid-state", want: unavailable},
		{name: "probe failure is not actor rejection", authorize: []string{""}, probe: "probe-error", want: unavailable},
		{name: "exact absence", authorize: []string{""}, probe: missingOrMismatch, want: missingOrMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var authCalls, probeCalls int
			handler, err := NewRouteOwnerHandler(RouteOwnerConfig{
				InstallationID: testInstallation, Peers: []RouteOwnerPeer{peer},
				AuthorizeSubject: func(context.Context, string, string, string) (bool, error) {
					if authCalls >= len(tc.authorize) {
						t.Error("unexpected IAM call")
						return false, access.ErrUnavailable
					}
					decision := tc.authorize[authCalls]
					authCalls++
					switch decision {
					case actorUnauthenticated:
						return false, access.ErrUnauthenticated
					case unavailable:
						return false, access.ErrUnavailable
					default:
						return decision == "", nil
					}
				},
				Probe: func(_ context.Context, request RouteRequest) ([]RouteProbeResult, error) {
					probeCalls++
					results := []RouteProbeResult{
						{Query: request.Queries[0], State: RouteAdmitted},
						{Query: request.Queries[1], State: RouteAdmitted},
					}
					switch tc.probe {
					case confirmed:
					case unavailable:
						results[1].State = RouteUnknown
					case missingOrMismatch:
						results[0].State, results[1].State = RouteRejected, RouteRejected
					case "wrong-query":
						request.Queries[1].RouteVersion = "r3"
						results[1].Query = request.Queries[1]
					case "short-batch":
						return results[:1], nil
					case "invalid-state":
						results[1].State = RouteProbeState(42)
					case "probe-error":
						return results, fmt.Errorf("error reading authority: %w", access.ErrUnauthenticated)
					default:
						t.Error("route read occurred before admission")
					}
					return results, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			original := actor
			if tc.account != "" {
				original.AccountID = tc.account
			}
			if tc.expired {
				original.ExpiresAt = time.Now().Add(-time.Minute).UTC().Truncate(time.Second)
			}
			request := routeOwnerTestPacket(t, original)
			response := routeOwnerTestReply(t, handler, connection, request)
			for _, item := range response.Items {
				if item.Result != tc.want || item.HTTPS != nil || item.WebCompatible != nil {
					t.Errorf("route facts leaked in an unconfirmed reply: %+v", item)
				}
			}
			wantProbeCalls := 0
			if tc.probe != "" {
				wantProbeCalls = 1
			}
			if authCalls != len(tc.authorize) || probeCalls != wantProbeCalls {
				t.Errorf("wrong authorization/read count: %d/%d", authCalls, probeCalls)
			}
		})
	}
}

func TestRouteOwnerRejectsInexactRequestsBeforeAuthorization(t *testing.T) {
	fixture := newTLSFixture(t)
	peer, connection := routeOwnerTestPeer(t, fixture, ioriIdentity)
	_, wrongPin := routeOwnerTestPeer(t, fixture, ioriIdentity)
	_, wrongURI := routeOwnerTestPeer(t, fixture, "spiffe://iori.example/other")
	handler, err := NewRouteOwnerHandler(RouteOwnerConfig{
		InstallationID: testInstallation, Peers: []RouteOwnerPeer{peer},
		AuthorizeSubject: func(context.Context, string, string, string) (bool, error) {
			t.Error("invalid request reached IAM")
			return false, access.ErrUnavailable
		},
		Probe: func(context.Context, RouteRequest) ([]RouteProbeResult, error) {
			t.Error("invalid request reached the route authority")
			return nil, access.ErrUnavailable
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	packet := routeOwnerTestPacket(t, testActor())
	body, err := json.Marshal(packet)
	if err != nil {
		t.Fatal(err)
	}
	marshal := func(packet wireRequest[routeSelector]) string {
		t.Helper()
		encoded, err := json.Marshal(packet)
		if err != nil {
			t.Fatal(err)
		}
		return string(encoded)
	}
	duplicate := packet
	duplicate.Items = []wireItem[routeSelector]{packet.Items[0], packet.Items[0]}
	tooMany := packet
	tooMany.Items = make([]wireItem[routeSelector], maxRouteItems+1)
	for _, tc := range []struct {
		name   string
		body   string
		change func(*http.Request)
		status int
	}{
		{name: "wrong installation", body: strings.Replace(string(body), testInstallation, "other-installation", 1), status: 400},
		{name: "unapproved RPC", body: strings.Replace(string(body), "ValidateSpec", "GetSpec", 1), status: 400},
		{name: "unknown nested field", body: strings.Replace(string(body), `"routeVersion":"r2"`, `"routeVersion":"r2","extra":"field"`, 1), status: 400},
		{name: "duplicate nested field", body: strings.Replace(string(body), `"routeVersion":"r2"`, `"routeVersion":"r2","routeVersion":"r2"`, 1), status: 400},
		{name: "null nested field", body: strings.Replace(string(body), `"routeVersion":"r2"`, `"routeVersion":null`, 1), status: 400},
		{name: "wrong item digest", body: strings.Replace(string(body), packet.Items[0].ItemID, "wrong-item-id", 1), status: 400},
		{name: "duplicate selector", body: marshal(duplicate), status: 400},
		{name: "batch limit", body: marshal(tooMany), status: 400},
		{name: "trailing JSON", body: string(body) + "{}", status: 400},
		{name: "oversized body", body: strings.Repeat(" ", maxPacketBytes+1), status: 413},
		{name: "wrong peer pin", change: func(r *http.Request) { r.TLS = wrongPin }, status: 403},
		{name: "wrong peer URI", change: func(r *http.Request) { r.TLS = wrongURI }, status: 403},
		{name: "missing mTLS", change: func(r *http.Request) { r.TLS = nil }, status: 403},
		{name: "bearer", change: func(r *http.Request) { r.Header.Set("Authorization", "Bearer ignored") }, status: 403},
		{name: "cookie", change: func(r *http.Request) { r.Header.Set("Cookie", "token=ignored") }, status: 403},
		{name: "query", change: func(r *http.Request) { r.URL.ForceQuery = true }, status: 404},
		{name: "method", change: func(r *http.Request) { r.Method = http.MethodGet }, status: 405},
		{name: "duplicate content type", change: func(r *http.Request) { r.Header.Add("Content-Type", "application/json") }, status: 415},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := tc.body
			if input == "" {
				input = string(body)
			}
			request := httptest.NewRequest(http.MethodPost, RoutePath, strings.NewReader(input))
			request.TLS = connection
			request.Header.Set("Content-Type", "application/json")
			if tc.change != nil {
				tc.change(request)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != tc.status || response.Body.Len() != 0 || response.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("got status %d, %d response bytes, cache policy %q", response.Code, response.Body.Len(), response.Header().Get("Cache-Control"))
			}
		})
	}
}

func TestRouteOwnerBodyReadStatus(t *testing.T) {
	peer, connection := routeOwnerTestPeer(t, newTLSFixture(t), ioriIdentity)
	var authorizations, probes int
	handler, err := NewRouteOwnerHandler(RouteOwnerConfig{
		InstallationID: testInstallation, Peers: []RouteOwnerPeer{peer},
		AuthorizeSubject: func(context.Context, string, string, string) (bool, error) {
			authorizations++
			return true, nil
		},
		Probe: func(_ context.Context, request RouteRequest) ([]RouteProbeResult, error) {
			probes++
			results := make([]RouteProbeResult, len(request.Queries))
			for i, query := range request.Queries {
				results[i] = RouteProbeResult{Query: query, State: RouteAdmitted}
			}
			return results, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	packet, err := json.Marshal(routeOwnerTestPacket(t, testActor()))
	if err != nil {
		t.Fatal(err)
	}
	atLimit := string(packet) + strings.Repeat(" ", maxPacketBytes-len(packet))
	overLimit := atLimit + strings.Repeat(" ", 64)
	for _, tc := range []struct {
		name          string
		input         string
		contentLength int64
		readError     error
		canceled      bool
		status        int
		read          int
	}{
		{name: "exact declared limit", input: atLimit, contentLength: maxPacketBytes, status: http.StatusOK, read: maxPacketBytes},
		{name: "exact chunked limit", input: atLimit, contentLength: -1, status: http.StatusOK, read: maxPacketBytes},
		{name: "oversized declared body", input: overLimit, contentLength: int64(len(overLimit)), status: http.StatusRequestEntityTooLarge, read: maxPacketBytes + 1},
		{name: "oversized chunked body", input: overLimit, contentLength: -1, status: http.StatusRequestEntityTooLarge, read: maxPacketBytes + 1},
		{name: "oversized declaration with truncated body", input: string(packet), contentLength: maxPacketBytes + 1,
			readError: io.ErrUnexpectedEOF, status: http.StatusBadRequest, read: len(packet)},
		{name: "oversized declaration after cancellation", input: string(packet), contentLength: maxPacketBytes + 1,
			readError: io.ErrUnexpectedEOF, canceled: true, status: http.StatusServiceUnavailable, read: len(packet)},
		{name: "oversized stream after cancellation", input: overLimit, contentLength: -1, canceled: true,
			status: http.StatusRequestEntityTooLarge, read: maxPacketBytes + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			authorizations, probes = 0, 0
			body := strings.NewReader(tc.input)
			var input io.Reader = body
			if tc.readError != nil {
				input = io.MultiReader(body, iotest.ErrReader(tc.readError))
			}
			req := httptest.NewRequest(http.MethodPost, RoutePath, input)
			req.TLS = connection
			req.ContentLength = tc.contentLength
			if tc.contentLength < 0 {
				req.TransferEncoding = []string{"chunked"}
			}
			req.Header.Set("Content-Type", "application/json")
			if tc.canceled {
				ctx, cancel := context.WithCancel(req.Context())
				cancel()
				req = req.WithContext(ctx)
			}
			reply := httptest.NewRecorder()
			handler.ServeHTTP(reply, req)
			if reply.Code != tc.status || reply.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("status = %d, cache policy = %q, want %d and no-store", reply.Code, reply.Header().Get("Cache-Control"), tc.status)
			}
			if tc.status == http.StatusOK {
				if authorizations != 2 || probes != 1 {
					t.Errorf("valid packet reached authorization %d times and probe %d times", authorizations, probes)
				}
			} else if authorizations != 0 || probes != 0 || reply.Body.Len() != 0 {
				t.Errorf("rejected packet reached authorization %d times and probe %d times and returned %d bytes", authorizations, probes, reply.Body.Len())
			}
			if got := len(tc.input) - body.Len(); got != tc.read {
				t.Errorf("read %d bytes, want %d", got, tc.read)
			}
		})
	}
}

func TestRouteOwnerCancellationStopsTheProbe(t *testing.T) {
	peer, connection := routeOwnerTestPeer(t, newTLSFixture(t), ioriIdentity)
	var probeCalled bool
	handler, err := NewRouteOwnerHandler(RouteOwnerConfig{
		InstallationID: testInstallation, Peers: []RouteOwnerPeer{peer}, Timeout: 20 * time.Millisecond,
		AuthorizeSubject: func(ctx context.Context, _, _, _ string) (bool, error) {
			<-ctx.Done()
			if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
				t.Errorf("authorization deadline error: %v", ctx.Err())
			}
			return true, nil
		},
		Probe: func(context.Context, RouteRequest) ([]RouteProbeResult, error) {
			probeCalled = true
			return nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	packet, err := json.Marshal(routeOwnerTestPacket(t, testActor()))
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, RoutePath, bytes.NewReader(packet))
	request.TLS = connection
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || response.Body.Len() != 0 || probeCalled {
		t.Errorf("deadline did not stop the lookup cleanly: status %d, probe %t", response.Code, probeCalled)
	}
}

func routeOwnerTestPeer(t *testing.T, fixture tlsFixture, uri string) (RouteOwnerPeer, *tls.ConnectionState) {
	t.Helper()
	peer, credential := databaseOwnerTestRole(t, fixture, uri, DatabaseDeclarationRole)
	leaf, err := x509.ParseCertificate(credential.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return RouteOwnerPeer{URI: peer.URI, SPKISHA256: peer.SPKISHA256}, &tls.ConnectionState{
		Version: tls.VersionTLS13, HandshakeComplete: true, PeerCertificates: []*x509.Certificate{leaf},
		VerifiedChains: [][]*x509.Certificate{{leaf, fixture.issuer}},
	}
}

func routeOwnerTestPacket(t *testing.T, actor access.Actor) wireRequest[routeSelector] {
	t.Helper()
	query := testRoute()
	request := wireRequest[routeSelector]{
		Version: wireVersion, RequestID: uuid.NewString(),
		Scope: wireScope{InstallationID: testInstallation, Address: wireAddress(query.Address), RPC: query.RPC,
			Actor: wireActor{SubjectID: actor.SubjectID, ClientID: actor.ClientID, AccountID: actor.AccountID,
				ACRLevel: actor.Level, ExpiresAt: actor.ExpiresAt.UTC().Format(time.RFC3339)}},
	}
	for _, id := range []string{query.RouteID, "route-2"} {
		item, err := makeWireItem(routeSelector{ComponentID: query.ComponentID, RouteID: id, RouteVersion: query.RouteVersion})
		if err != nil {
			t.Fatal(err)
		}
		request.Items = append(request.Items, item)
	}
	return request
}

func routeOwnerTestReply(t *testing.T, handler http.Handler, connection *tls.ConnectionState, packet wireRequest[routeSelector]) wireResponse[routeSelector] {
	t.Helper()
	body, err := json.Marshal(packet)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, RoutePath, bytes.NewReader(body))
	request.TLS = connection
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected owner response status: %d", response.Code)
	}
	reply, err := decodeResponse[routeSelector](response.Body.Bytes())
	if err != nil || reply.Version != packet.Version || reply.RequestID != packet.RequestID || reply.Scope != packet.Scope ||
		len(reply.Items) != len(packet.Items) {
		t.Fatalf("owner did not echo the exact request envelope: %v", err)
	}
	for i, item := range reply.Items {
		if item.wireItem != packet.Items[i] {
			t.Fatalf("owner did not echo request item %d", i)
		}
	}
	return reply
}

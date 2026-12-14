// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	runtimewebsocket "golang.org/x/net/websocket"
)

const sandboxTestToken = "one-use_CRItoken"
const sandboxTestPort = 8443

func sandboxTestServer(t *testing.T, handler http.Handler) (*httptest.Server, url.URL, *x509.CertPool) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	origin, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	return server, *origin, roots
}

func sandboxTestEndpoint(origin url.URL) string {
	return origin.String() + "/portforward/" + sandboxTestToken
}

func sandboxTestMarkers() [][]byte {
	return [][]byte{{0, sandboxTestPort & 255, sandboxTestPort >> 8}, {1, sandboxTestPort & 255, sandboxTestPort >> 8}}
}

func TestSandboxStreamRoundTripWithCRIFraming(t *testing.T) {
	want := bytes.Repeat([]byte("sandbox"), 16<<10)
	handler := runtimewebsocket.Server{
		Handshake: func(config *runtimewebsocket.Config, req *http.Request) error {
			if req.URL.RequestURI() != "/portforward/"+sandboxTestToken ||
				len(config.Protocol) != 1 || config.Protocol[0] != sandboxStreamProtocol {
				return errors.New("unexpected port-forward request")
			}
			return nil
		},
		Handler: func(ws *runtimewebsocket.Conn) {
			for _, frame := range sandboxTestMarkers() {
				if err := runtimewebsocket.Message.Send(ws, frame); err != nil {
					return
				}
			}
			var received int
			for received < len(want) {
				var frame []byte
				if err := runtimewebsocket.Message.Receive(ws, &frame); err != nil {
					return
				}
				if len(frame) < 2 || len(frame) > sandboxStreamWriteSize+1 || frame[0] != 0 {
					t.Error("invalid CRI data frame")
					return
				}
				received += len(frame) - 1
				if err := runtimewebsocket.Message.Send(ws, frame); err != nil {
					return
				}
			}
		},
	}
	_, origin, roots := sandboxTestServer(t, handler)
	setup, cancelSetup := context.WithTimeout(t.Context(), time.Second)
	conn, err := dialSandboxStream(setup, origin, roots, sandboxTestEndpoint(origin), sandboxTestPort)
	cancelSetup()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		n, err := conn.Write(want)
		if err == nil && n != len(want) {
			err = io.ErrShortWrite
		}
		result <- err
	}()
	got := make([]byte, len(want))
	if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(want, got) {
		t.Fatalf("streamed bytes mismatch: %v", err)
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
}

func TestSandboxStreamRejectsUnsafeLocator(t *testing.T) {
	origin := url.URL{Scheme: "https", Host: "127.0.0.1:10443"}
	base := origin.String()
	for _, locator := range []string{
		"http://127.0.0.1:10443/portforward/token",
		"https://127.0.0.2:10443/portforward/token",
		"https://127.0.0.1:443/portforward/token",
		"https://127.0.0.1/portforward/token",
		"https://user:secret@127.0.0.1:10443/portforward/token",
		"/portforward/token",
		base + "/exec/token",
		base + "/portforward/",
		base + "/portforward/token/other",
		base + "/portforward/%74oken",
		base + "/portforward/.",
		base + "/portforward/token?",
		base + "/portforward/token?port=8443",
		base + "/portforward/token#",
		base + "/portforward/token#fragment",
	} {
		if _, accepted := sandboxStreamLocation(origin, locator); accepted {
			t.Errorf("accepted unsafe locator %q", locator)
		}
	}
}

func TestSandboxStreamRejectsInvalidHandshake(t *testing.T) {
	markers := sandboxTestMarkers()
	for _, test := range []struct {
		name     string
		protocol string
		kind     int
		initial  [][]byte
	}{
		{"missing subprotocol", "", websocket.BinaryMessage, markers},
		{"text setup", sandboxStreamProtocol, websocket.TextMessage, markers},
		{"duplicate channel", sandboxStreamProtocol, websocket.BinaryMessage, [][]byte{markers[0], markers[0]}},
		{"wrong port", sandboxStreamProtocol, websocket.BinaryMessage, [][]byte{markers[0], {1, 0, 1}}},
		{"unknown channel", sandboxStreamProtocol, websocket.BinaryMessage, [][]byte{markers[0], {2, 0, 1}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			upgrader := websocket.Upgrader{Subprotocols: []string{test.protocol}}
			_, origin, roots := sandboxTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ws, err := upgrader.Upgrade(w, r, nil)
				if err != nil {
					return
				}
				defer ws.Close()
				for _, frame := range test.initial {
					if ws.WriteMessage(test.kind, frame) != nil {
						return
					}
				}
			}))
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			conn, err := dialSandboxStream(ctx, origin, roots, sandboxTestEndpoint(origin), sandboxTestPort)
			if conn != nil || !errors.Is(err, ErrSandboxStream) {
				t.Fatalf("invalid handshake returned %v, %v", conn, err)
			}
		})
	}
}

func TestSandboxStreamRejectsUnexpectedPayload(t *testing.T) {
	for _, test := range []struct {
		name    string
		kind    int
		payload []byte
	}{
		{"runtime error", websocket.BinaryMessage, []byte("\x01private runtime address")},
		{"unknown channel", websocket.BinaryMessage, []byte{2, 0}},
		{"text data", websocket.TextMessage, []byte{0, 1}},
		{"no channel", websocket.BinaryMessage, []byte{}},
		{"oversized data", websocket.BinaryMessage, make([]byte, sandboxStreamFrameLimit+1)},
		{"normal close without full response", websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, "")},
		{"runtime shutdown without full response", websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseGoingAway, "")},
	} {
		t.Run(test.name, func(t *testing.T) {
			upgrader := websocket.Upgrader{Subprotocols: []string{sandboxStreamProtocol}}
			_, origin, roots := sandboxTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ws, err := upgrader.Upgrade(w, r, nil)
				if err != nil {
					return
				}
				defer ws.Close()
				for _, frame := range sandboxTestMarkers() {
					if ws.WriteMessage(websocket.BinaryMessage, frame) != nil {
						return
					}
				}
				_ = ws.WriteMessage(test.kind, test.payload)
			}))
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			conn, err := dialSandboxStream(ctx, origin, roots, sandboxTestEndpoint(origin), sandboxTestPort)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetReadDeadline(time.Now().Add(time.Second))
			var data [64]byte
			n, err := conn.Read(data[:])
			if n != 0 || err != ErrSandboxStream {
				t.Fatalf("invalid payload returned %d bytes and %v", n, err)
			}
			if _, err := conn.Write([]byte("closed")); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("write after protocol failure returned %v", err)
			}
		})
	}
}

func TestSandboxStreamClosesCanceledUpgrade(t *testing.T) {
	received := make(chan struct{})
	finished := make(chan struct{})
	_, origin, roots := sandboxTestServer(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(received)
		select {
		case <-r.Context().Done():
			close(finished)
		case <-t.Context().Done():
		}
	}))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		conn, err := dialSandboxStream(ctx, origin, roots, sandboxTestEndpoint(origin), sandboxTestPort)
		if conn != nil {
			_ = conn.Close()
		}
		result <- err
	}()
	select {
	case <-received:
		cancel()
	case <-time.After(time.Second):
		t.Fatal("TLS server did not receive the upgrade request")
	}
	select {
	case err := <-result:
		if err != ErrSandboxStream {
			t.Fatalf("cancelled upgrade returned %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancellation did not interrupt the HTTP handshake")
	}
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("peer socket remained open")
	}
}

func TestSandboxStreamRejectsRedirectAndUntrustedTLS(t *testing.T) {
	var requests atomic.Int64
	_, origin, roots := sandboxTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/another-token") {
			t.Error("followed the streaming redirect")
		}
		requests.Add(1)
		http.Redirect(w, r, "/portforward/another-token", http.StatusFound)
	}))
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for _, trust := range []*x509.CertPool{x509.NewCertPool(), roots} {
		conn, err := dialSandboxStream(ctx, origin, trust, sandboxTestEndpoint(origin), sandboxTestPort)
		if conn != nil || err != ErrSandboxStream {
			t.Fatalf("unexpected HTTP/TLS result %v, %v", conn, err)
		}
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("streaming server received %d requests", got)
	}
}

func TestSandboxStreamWriteDeadlineSurvivesWebSocketDeadline(t *testing.T) {
	local, remote := net.Pipe()
	defer remote.Close()
	wire := &sandboxStreamWire{Conn: local, socket: local}
	defer wire.Close()
	result := make(chan error, 1)
	go func() {
		_ = wire.SetWriteDeadline(time.Time{})
		_, err := wire.Write([]byte("blocked"))
		result <- err
	}()
	if err := wire.setCallerWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("blocked write returned %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("caller deadline did not interrupt the WebSocket write")
	}
}

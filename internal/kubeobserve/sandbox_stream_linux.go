// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

const (
	sandboxStreamProtocol   = "v4.channel.k8s.io"
	sandboxStreamHeaders    = 16 << 10
	sandboxStreamFrameLimit = 64 << 10
	sandboxStreamWriteSize  = 16 << 10
)

// ErrSandboxStream reports a failed sandbox port-forward stream. Runtime
// locators and error-channel payloads are deliberately excluded.
var ErrSandboxStream = errors.New("local sandbox port-forward stream unavailable")

var sandboxStreamPath = regexp.MustCompile(`^/portforward/[A-Za-z0-9_-]{1,512}$`)

func sandboxStreamLocation(origin url.URL, endpoint string) (url.URL, bool) {
	location, err := url.Parse(endpoint)
	if err != nil || origin.Scheme != "https" || location.Scheme != origin.Scheme ||
		location.Host != origin.Host || location.User != nil || location.Opaque != "" ||
		location.RawPath != "" || location.RawQuery != "" || location.ForceQuery ||
		location.Fragment != "" || location.RawFragment != "" || location.String() != endpoint ||
		!sandboxStreamPath.MatchString(location.Path) {
		return url.URL{}, false
	}
	location.Scheme = "wss"
	return *location, true
}

func dialSandboxStream(ctx context.Context, origin url.URL, roots *x509.CertPool, endpoint string, port uint16) (net.Conn, error) {
	location, valid := sandboxStreamLocation(origin, endpoint)
	if !valid || roots == nil || port == 0 {
		return nil, ErrSandboxStream
	}
	dialer := tls.Dialer{Config: &tls.Config{
		RootCAs:    roots.Clone(),
		ServerName: origin.Hostname(),
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"http/1.1"},
	}}
	conn, err := dialer.DialContext(ctx, "tcp", origin.Host)
	if err != nil {
		return nil, ErrSandboxStream
	}
	secured := conn.(*tls.Conn)
	wire := &sandboxStreamWire{
		Conn:    secured,
		socket:  secured.NetConn(),
		upgrade: &io.LimitedReader{R: secured, N: sandboxStreamHeaders},
	}
	stopCancel := context.AfterFunc(ctx, func() { _ = wire.Close() })
	defer stopCancel()
	established := false
	defer func() {
		if !established {
			_ = wire.Close()
		}
	}()

	dialWebSocket := websocket.Dialer{
		Subprotocols: []string{sandboxStreamProtocol},
		// The CRI server treats each frame as a separate channel payload.
		// Reserve room for the channel byte and keep each write in one frame.
		WriteBufferSize: sandboxStreamWriteSize + 1,
		NetDialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			return wire, nil
		},
	}
	ws, response, err := dialWebSocket.DialContext(ctx, location.String(), nil)
	if err != nil {
		return nil, ErrSandboxStream
	}
	wire.upgrade = nil
	protocols := response.Header.Values("Sec-WebSocket-Protocol")
	if len(protocols) != 1 || ws.Subprotocol() != sandboxStreamProtocol ||
		len(response.Header.Values("Sec-WebSocket-Extensions")) != 0 {
		return nil, ErrSandboxStream
	}
	if deadline, ok := ctx.Deadline(); ok {
		// The WebSocket dialer clears its deadline after the HTTP upgrade.
		if err := wire.SetDeadline(deadline); err != nil {
			return nil, ErrSandboxStream
		}
	}
	ws.SetReadLimit(3)
	var initialized [2]bool
	for range initialized {
		kind, msg, err := ws.ReadMessage()
		if err != nil || kind != websocket.BinaryMessage || len(msg) != 3 ||
			msg[0] > 1 || initialized[msg[0]] || binary.LittleEndian.Uint16(msg[1:]) != port {
			return nil, ErrSandboxStream
		}
		initialized[msg[0]] = true
	}
	ws.SetReadLimit(sandboxStreamFrameLimit)
	if err := wire.SetDeadline(time.Time{}); err != nil || !stopCancel() || ctx.Err() != nil {
		return nil, ErrSandboxStream
	}
	established = true
	return &sandboxStream{wire: wire, ws: ws}, nil
}

// sandboxStreamWire tracks both the caller's write deadline and the private
// WebSocket deadline. The WebSocket implementation sets its own deadline
// before every write, including control frames sent from a reader.
type sandboxStreamWire struct {
	net.Conn
	socket  net.Conn
	upgrade *io.LimitedReader
	closed  atomic.Bool

	deadlineMu        sync.Mutex
	callerDeadline    time.Time
	websocketDeadline time.Time
}

func (w *sandboxStreamWire) Read(p []byte) (int, error) {
	if w.upgrade != nil {
		return w.upgrade.Read(p)
	}
	return w.Conn.Read(p)
}

func (w *sandboxStreamWire) Close() error {
	if !w.closed.CompareAndSwap(false, true) {
		return nil
	}
	return w.socket.Close()
}

func (w *sandboxStreamWire) SetWriteDeadline(deadline time.Time) error {
	w.deadlineMu.Lock()
	defer w.deadlineMu.Unlock()
	w.websocketDeadline = deadline
	return w.applyWriteDeadline()
}

func (w *sandboxStreamWire) setCallerWriteDeadline(deadline time.Time) error {
	w.deadlineMu.Lock()
	defer w.deadlineMu.Unlock()
	w.callerDeadline = deadline
	return w.applyWriteDeadline()
}

func (w *sandboxStreamWire) applyWriteDeadline() error {
	deadline := w.websocketDeadline
	if deadline.IsZero() || (!w.callerDeadline.IsZero() && w.callerDeadline.Before(deadline)) {
		deadline = w.callerDeadline
	}
	return w.Conn.SetWriteDeadline(deadline)
}

type sandboxStream struct {
	wire *sandboxStreamWire
	ws   *websocket.Conn

	readMu  sync.Mutex
	pending []byte
	readErr error
	writeMu sync.Mutex
}

func (s *sandboxStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.readMu.Lock()
	defer s.readMu.Unlock()
	if s.readErr != nil {
		return 0, s.readErr
	}
	if s.wire.closed.Load() {
		return 0, net.ErrClosed
	}
	if len(s.pending) == 0 {
		kind, msg, err := s.ws.ReadMessage()
		switch {
		case websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway):
			s.readErr = io.EOF
		case err != nil:
			s.readErr = sandboxStreamError(err)
		case kind != websocket.BinaryMessage || len(msg) < 2 || msg[0] != 0:
			s.readErr = ErrSandboxStream
		default:
			s.pending = msg[1:]
		}
		if s.readErr != nil {
			_ = s.Close()
			return 0, s.readErr
		}
	}
	n := copy(p, s.pending)
	s.pending = s.pending[n:]
	return n, nil
}

func (s *sandboxStream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.wire.closed.Load() {
		return 0, net.ErrClosed
	}
	frame := make([]byte, 1+min(len(p), sandboxStreamWriteSize))
	for written := 0; written < len(p); {
		chunk := copy(frame[1:], p[written:])
		if err := s.ws.WriteMessage(websocket.BinaryMessage, frame[:1+chunk]); err != nil {
			_ = s.Close()
			return written, sandboxStreamError(err)
		}
		written += chunk
	}
	return len(p), nil
}

func (s *sandboxStream) Close() error         { return sandboxStreamError(s.wire.Close()) }
func (s *sandboxStream) LocalAddr() net.Addr  { return s.wire.LocalAddr() }
func (s *sandboxStream) RemoteAddr() net.Addr { return s.wire.RemoteAddr() }

func (s *sandboxStream) SetDeadline(deadline time.Time) error {
	return errors.Join(s.SetReadDeadline(deadline), s.SetWriteDeadline(deadline))
}

func (s *sandboxStream) SetReadDeadline(deadline time.Time) error {
	return sandboxStreamError(s.wire.SetReadDeadline(deadline))
}

func (s *sandboxStream) SetWriteDeadline(deadline time.Time) error {
	return sandboxStreamError(s.wire.setCallerWriteDeadline(deadline))
}

func sandboxStreamError(err error) error {
	var timeout net.Error
	switch {
	case err == nil:
		return nil
	case errors.Is(err, net.ErrClosed):
		return net.ErrClosed
	case errors.As(err, &timeout) && timeout.Timeout():
		return os.ErrDeadlineExceeded
	default:
		return ErrSandboxStream
	}
}

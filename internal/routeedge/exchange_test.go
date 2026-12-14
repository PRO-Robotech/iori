// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeedge

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPrepareRequestCanonicalFraming(t *testing.T) {
	raw := "POST /api/a%2Fb?q=original%20value HTTP/1.1\r\n" +
		"Host: route.example\r\nTransfer-Encoding: chunked\r\n" +
		"Connection: keep-alive, X-Hop\r\nX-Hop: hidden\r\n" +
		"Forwarded: for=forged\r\nX-Forwarded-For: forged\r\n" +
		"Iori-Request-Id: forged\r\nAccept: application/json\r\n\r\n" +
		"4\r\nbody\r\n0\r\n\r\n"
	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := prepareRequest(req, 4)
	if err != nil {
		t.Fatal(err)
	}
	if req.Header.Get("X-Hop") != "hidden" || req.Header.Get(RequestIDHeader) != "forged" {
		t.Fatal("preparing the request mutated the source headers")
	}
	var wire bytes.Buffer
	if err := prepared.Write(&wire); err != nil {
		t.Fatal(err)
	}
	got := wire.String()
	for _, want := range []string{
		"POST /api/a%2Fb?q=original%20value HTTP/1.1\r\n", "Host: route.example\r\n",
		"Accept: application/json\r\n", "Connection: close\r\n", "Content-Length: 4\r\n", "\r\n\r\nbody",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("canonical request omitted %q", want)
		}
	}
	for _, forbidden := range []string{
		"X-Hop:", "Forwarded:", "X-Forwarded-", RequestIDHeader + ":",
		"Transfer-Encoding:", "Trailer:", "User-Agent:",
	} {
		if strings.Contains(got, forbidden) {
			t.Errorf("canonical request retained %q", forbidden)
		}
	}
}

func TestPrepareRequestRejectsUnsupportedFraming(t *testing.T) {
	for _, test := range []struct {
		name   string
		method string
		target string
		change func(*http.Request)
		want   error
	}{
		{name: "absolute proxy target", method: "GET", target: "https://route.example/path", want: errInvalidRequest},
		{name: "CONNECT", method: "CONNECT", target: "route.example:443", want: errUnsupportedRequest},
		{name: "asterisk", method: "OPTIONS", target: "*", want: errUnsupportedRequest},
		{name: "host authority injection", method: "GET", target: "/", change: func(req *http.Request) {
			req.Host = "user@route.example"
		}, want: errInvalidRequest},
		{name: "upgrade", method: "GET", target: "/", change: func(req *http.Request) {
			req.Header.Set("Connection", "keep-alive, Upgrade")
		}, want: errUnsupportedRequest},
		{name: "request trailer", method: "POST", target: "/", change: func(req *http.Request) {
			req.Trailer = http.Header{"X-Trailer": nil}
		}, want: errUnsupportedRequest},
		{name: "ambiguous parsed transfer data", method: "POST", target: "/", change: func(req *http.Request) {
			req.TransferEncoding = []string{"chunked"}
			req.Header.Set("Content-Length", "0")
		}, want: errInvalidRequest},
		{name: "oversized body", method: "POST", target: "/", change: func(req *http.Request) {
			req.Body = io.NopCloser(strings.NewReader("long body"))
			req.ContentLength = -1
		}, want: errRequestTooLarge},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequest(test.method, test.target, nil)
			if test.change != nil {
				test.change(req)
			}
			out, err := prepareRequest(req, 4)
			if err != test.want || out != nil {
				t.Fatalf("got request %v, error %v, want %v", out, err, test.want)
			}
		})
	}
}

func TestExchangeFramingRejectsIncompleteOrAmbiguousResponse(t *testing.T) {
	for _, test := range []struct {
		name string
		wire string
	}{
		{"incomplete content length", "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nbody"},
		{"incomplete chunks", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n"},
		{"unterminated trailer block", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\n"},
		{"declared trailer", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Extra\r\n\r\n4\r\nbody\r\n0\r\nX-Extra: tail\r\n\r\n"},
		{"undeclared trailer", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\nX-Extra: tail\r\n\r\n"},
		{"invalid no content framing", "HTTP/1.1 204 No Content\r\nContent-Length: 8\r\n\r\nunframed"},
		{"close delimited", "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nbody"},
		{"ambiguous transfer", "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\n\r\n"},
		{"oversized content length", "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nlong body"},
		{"oversized chunks", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n9\r\nlong body\r\n0\r\n\r\n"},
		{"oversized headers", "HTTP/1.1 200 OK\r\nX-Long: " + strings.Repeat("a", maxReplyHeaders) + "\r\nContent-Length: 0\r\n\r\n"},
		{"informational", "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"},
		{"switching protocols", "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := testBackendExchange(t, http.MethodGet, test.wire, 4)
			if err != errUpstream || got.status != 0 || got.headers != nil || got.body != nil {
				t.Fatalf("failed upstream exchange exposed a reply: %+v, %v", got, err)
			}
		})
	}
}

func TestExchangeFramingReturnsCompleteResponse(t *testing.T) {
	const fields = "Connection: close, X-Hop\r\nX-Hop: hidden\r\n" +
		"Forwarded: for=forged\r\nX-Forwarded-Proto: forged\r\n" +
		"Iori-Request-Id: forged\r\nSet-Cookie: one=1\r\nSet-Cookie: two=2\r\n"
	for _, test := range []struct {
		name       string
		method     string
		status     int
		wire       string
		wantBody   string
		wantLength string
	}{
		{"content length", "GET", 200, "Content-Length: 4\r\n\r\nbody", "body", "4"},
		{"chunked", "GET", 200, "Transfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\n\r\n", "body", ""},
		{"head", "HEAD", 200, "Content-Length: 123\r\n\r\n", "", "123"},
		{"no content", "GET", 204, "\r\n", "", ""},
		{"not modified", "GET", 304, "Content-Length: 123\r\n\r\n", "", "123"},
	} {
		t.Run(test.name, func(t *testing.T) {
			wire := fmt.Sprintf("HTTP/1.1 %d %s\r\n%s%s", test.status, http.StatusText(test.status), fields, test.wire)
			got, err := testBackendExchange(t, test.method, wire, 4)
			if err != nil || got.status != test.status || string(got.body) != test.wantBody ||
				got.headers.Get("Content-Length") != test.wantLength {
				t.Fatalf("incorrect upstream reply: %+v, %v", got, err)
			}
			if got := got.headers.Values("Set-Cookie"); len(got) != 2 || got[0] != "one=1" || got[1] != "two=2" {
				t.Fatalf("lost end-to-end response cookies: %v", got)
			}
			for _, name := range []string{
				"Connection", "X-Hop", "Forwarded", "X-Forwarded-Proto",
				RequestIDHeader, "Trailer", "X-Extra", "Transfer-Encoding",
			} {
				if got.headers.Values(name) != nil {
					t.Errorf("response retained %q", name)
				}
			}
		})
	}
}

func testBackendExchange(t *testing.T, method, wire string, limit int64) (httpReply, error) {
	t.Helper()
	req, err := prepareRequest(httptest.NewRequest(method, "/", nil), limit)
	if err != nil {
		t.Fatal(err)
	}
	edge, backend := net.Pipe()
	defer edge.Close()
	_ = edge.SetDeadline(time.Now().Add(3 * time.Second))
	done := make(chan error, 1)
	go func() {
		defer backend.Close()
		if _, err := http.ReadRequest(bufio.NewReader(backend)); err != nil {
			done <- err
			return
		}
		// A rejected response may cause the edge to close before this write
		// finishes. The handler receives the exchange decision first.
		_, _ = io.WriteString(backend, wire)
		done <- nil
	}()
	reply, exchangeErr := exchange(edge, req, limit)
	_ = edge.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	return reply, exchangeErr
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptrace"
	"os"
	"sync/atomic"
	"time"
)

type workloadEnrollmentTransport struct {
	*http.Transport
	peerDeadline func(tls.ConnectionState, time.Time) time.Time
}

func (t *workloadEnrollmentTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.peerDeadline == nil {
		return t.Transport.RoundTrip(req)
	}
	var trust atomic.Pointer[time.Time]
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		// Each request owns its HTTP/1 connection. Bound its I/O before
		// sending the bearer, even when the caller's deadline is later.
		if conn, ok := info.Conn.(*tls.Conn); ok {
			deadline := t.peerDeadline(conn.ConnectionState(), time.Now())
			if !deadline.IsZero() && conn.SetDeadline(deadline) == nil {
				trust.Store(&deadline)
				return
			}
		}
		_ = info.Conn.Close()
	}}
	response, err := t.Transport.RoundTrip(req.WithContext(httptrace.WithClientTrace(req.Context(), trace)))
	if err != nil {
		return nil, err
	}
	deadline := trust.Load()
	if deadline == nil || !time.Now().Before(*deadline) {
		_ = response.Body.Close()
		return nil, os.ErrDeadlineExceeded
	}
	response.Body = workloadEnrollmentBody{ReadCloser: response.Body, deadline: *deadline}
	return response, nil
}

type workloadEnrollmentBody struct {
	io.ReadCloser
	deadline time.Time
}

func (b workloadEnrollmentBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	// Deadline enforcement on the socket does not cover buffered bytes.
	if !time.Now().Before(b.deadline) {
		return n, os.ErrDeadlineExceeded
	}
	return n, err
}

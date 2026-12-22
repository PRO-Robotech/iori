// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptrace"
	"os"
	"sync/atomic"
	"time"

	"github.com/PRO-Robotech/iori/internal/tlstrust"
)

type workloadEnrollmentTransport struct {
	*http.Transport
	peerDeadline func(tls.ConnectionState, time.Time) time.Time
}

type workloadEnrollmentTrustKey struct{}

// A single operation can read several peers. Their evidence is valid only
// until the first peer loses trust, even during retries on a newer peer.
func (c *WorkloadEnrollmentVerifier) enrollmentContext(parent context.Context) (context.Context, context.CancelFunc) {
	if c.transport.peerDeadline == nil {
		return context.WithTimeout(parent, c.timeout)
	}
	var trust tlstrust.Deadline
	trust.Shorten(time.Now().Add(c.timeout))
	ctx, cancel := trust.Bind(parent)
	return context.WithValue(ctx, workloadEnrollmentTrustKey{}, &trust), func() {
		cancel()
		trust.Close()
	}
}

func workloadEnrollmentResult(ctx context.Context) error {
	if trust, _ := ctx.Value(workloadEnrollmentTrustKey{}).(*tlstrust.Deadline); trust != nil && !trust.Valid() {
		return transportError(os.ErrDeadlineExceeded, false)
	}
	return ctx.Err()
}

func (t *workloadEnrollmentTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.peerDeadline == nil {
		return t.Transport.RoundTrip(req)
	}
	ctx := req.Context()
	trust, _ := ctx.Value(workloadEnrollmentTrustKey{}).(*tlstrust.Deadline)
	if trust == nil || !trust.Valid() {
		return nil, os.ErrDeadlineExceeded
	}
	var requestDeadline atomic.Pointer[time.Time]
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		// Each request owns its HTTP/1 connection. Bound its I/O before
		// sending the bearer, even when the caller's deadline is later.
		if conn, ok := info.Conn.(*tls.Conn); ok {
			deadline := t.peerDeadline(conn.ConnectionState(), time.Now())
			if !deadline.IsZero() {
				trust.Shorten(deadline)
				deadline = trust.Time()
				if trust.Valid() && conn.SetDeadline(deadline) == nil {
					requestDeadline.Store(&deadline)
					return
				}
			}
		}
		_ = info.Conn.Close()
	}}
	response, err := t.Transport.RoundTrip(req.WithContext(httptrace.WithClientTrace(ctx, trace)))
	if err != nil {
		if !trust.Valid() {
			return nil, os.ErrDeadlineExceeded
		}
		return nil, err
	}
	deadline := requestDeadline.Load()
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

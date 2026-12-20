// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultpath

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

const nativeWorkloadChallengeTimeout = vaultkv.MaxOperationTime + workloaddelivery.MaxPrepareDuration

// NativeWorkloadTimeout bounds opening authentication, independent observation,
// and the closing read on one Deployment workload connection.
const NativeWorkloadTimeout = nativeWorkloadChallengeTimeout + vaultkv.MaxOperationTime

const nativeWorkloadChallengeHeader = "Iori-Workload-Challenge"

// ErrObservationUnavailable is an explicit failure before the Guard issued
// a challenge. No proof that could authorize an OpenBao read was sent.
var ErrObservationUnavailable = errors.New("workload Guard observation unavailable")

// DispatchNativeWorkload keeps the pinned workload connection open
// during independent guard observation, then signs the guard's challenge for
// one read within the ordinary Vault operation window.
func (c *Client) DispatchNativeWorkload(ctx context.Context, op workloadgrant.Request, proof string, originalJWT []byte, signer *workloadgrant.Signer) ([]string, error) {
	route, err := c.workloadDispatchRoute(ctx, op, proof, originalJWT)
	if err != nil {
		return nil, err
	}
	if c.native == nil || signer.Endpoint() != c.endpoint ||
		(!op.Approval.MatchesJob("") && (!signer.AllowsNativeJobs() || !op.Approval.MatchesJob("native-jobs"))) {
		return nil, vaultkv.ErrUnavailable
	}
	op.Keys = slices.Clone(op.Keys)
	op.DatabaseBindingDigests = slices.Clone(op.DatabaseBindingDigests)
	started := time.Now()
	ctx, cancel := context.WithDeadline(ctx, started.Add(NativeWorkloadTimeout))
	defer cancel()
	challengeDeadline := started.Add(nativeWorkloadChallengeTimeout)
	challengeTimer := time.AfterFunc(time.Until(challengeDeadline), cancel)
	defer challengeTimer.Stop()

	bodyCtx, closeBody := context.WithCancel(ctx)
	body := &nativeDispatchBody{ctx: bodyCtx, close: closeBody, ready: make(chan struct{})}
	defer body.Close()
	written := make(chan error, 1)
	trace := &httptrace.ClientTrace{
		Got1xxResponse: func(status int, header textproto.MIMEHeader) error {
			challenge := nativeWorkloadChallenge(header)
			now := time.Now()
			if status != http.StatusEarlyHints || challenge == "" || challenge == op.AttemptID ||
				body.final.AttemptID != "" || ctx.Err() != nil || !now.Before(challengeDeadline) {
				cancel()
				return vaultkv.ErrUnavailable
			}
			final := nativeClosingOperation(ctx, op, challenge, now)
			compact, err := signer.Sign(now, final)
			if err != nil || !challengeTimer.Stop() || ctx.Err() != nil || !time.Now().Before(final.Deadline) {
				cancel()
				return vaultkv.ErrUnavailable
			}
			finalTimer := time.AfterFunc(time.Until(final.Deadline), cancel)
			context.AfterFunc(ctx, func() { finalTimer.Stop() })
			body.final = final
			body.proof = strings.NewReader(compact)
			close(body.ready)
			return nil
		},
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			written <- info.Err
		},
	}
	route.Method = http.MethodPost
	request, err := c.newWorkloadDispatchRequest(httptrace.WithClientTrace(ctx, trace), route, proof, originalJWT, body)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/jose")
	request.ContentLength = -1
	request.TransferEncoding = []string{"chunked"}
	request.Close = true
	response, err := c.native.Do(request)
	if err != nil {
		return nil, vaultkv.ErrUnavailable
	}
	defer response.Body.Close()
	if ctx.Err() != nil || response.ProtoMajor != 1 || response.ProtoMinor != 1 || len(response.Header.Values(nativeWorkloadChallengeHeader)) != 0 {
		return nil, vaultkv.ErrUnavailable
	}
	if response.StatusCode == http.StatusUnauthorized {
		return nil, access.ErrUnauthenticated
	}
	select {
	case <-body.ready:
	default:
		if response.StatusCode == http.StatusServiceUnavailable {
			return nil, ErrObservationUnavailable
		}
		return nil, vaultkv.ErrUnavailable
	}
	if response.StatusCode != http.StatusOK {
		return nil, vaultkv.ErrUnavailable
	}
	select {
	case err := <-written:
		if err != nil {
			return nil, vaultkv.ErrUnavailable
		}
	case <-ctx.Done():
		return nil, vaultkv.ErrUnavailable
	}
	values, err := readWorkloadDispatchReceipt(ctx, response, body.final)
	if err == nil && !time.Now().Before(body.final.Deadline) {
		clear(values)
		return nil, vaultkv.ErrUnavailable
	}
	return values, err
}

func nativeWorkloadChallenge(header textproto.MIMEHeader) string {
	challenge := header.Values(nativeWorkloadChallengeHeader)
	if len(challenge) != 1 || !jwsv1.ValidJTI(challenge[0]) {
		return ""
	}
	for name := range header {
		switch name {
		case nativeWorkloadChallengeHeader, "Cache-Control", "X-Content-Type-Options":
		default:
			return ""
		}
	}
	return challenge[0]
}

func nativeClosingOperation(ctx context.Context, op workloadgrant.Request, challenge string, now time.Time) workloadgrant.Request {
	deadline := now.Add(vaultkv.MaxOperationTime)
	if op.Token.Actor.ExpiresAt.Before(deadline) {
		deadline = op.Token.Actor.ExpiresAt
	}
	if parent, ok := ctx.Deadline(); ok && parent.Before(deadline) {
		deadline = parent
	}
	op.AttemptID = challenge
	op.StartedAt = now.Truncate(time.Millisecond)
	op.Deadline = deadline.Truncate(time.Millisecond)
	return op
}

// The transport flushes streaming request headers before the first body read.
// Publication through ready keeps that read blocked until the closing proof exists.
type nativeDispatchBody struct {
	ctx   context.Context
	close context.CancelFunc
	ready chan struct{}
	proof *strings.Reader
	final workloadgrant.Request
}

func (b *nativeDispatchBody) Read(p []byte) (int, error) {
	select {
	case <-b.ready:
	case <-b.ctx.Done():
		return 0, b.ctx.Err()
	}
	if err := b.ctx.Err(); err != nil {
		return 0, err
	}
	if !time.Now().Before(b.final.Deadline) {
		return 0, vaultkv.ErrUnavailable
	}
	return b.proof.Read(p)
}

func (b *nativeDispatchBody) Close() error {
	b.close()
	return nil
}

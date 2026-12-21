// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controlpull

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// Run maintains up to concurrency worker streams. Each stream the API gives a
// job is closed after that job. Disconnected workers reconnect without retrying
// any job. A handler must honor cancellation of its context.
func Run(ctx context.Context, path string, concurrency int, handle Handler) error {
	return (socketProfile{apiUID: uint32(os.Geteuid())}).run(ctx, path, concurrency, handle)
}

// RunNode maintains worker streams for an API with the configured effective
// UID and GID. The controller must run with effective UID 0 and that GID.
func RunNode(ctx context.Context, path string, apiUID, groupID uint32, concurrency int, handle Handler) error {
	profile, err := nodeSocketProfile(apiUID, groupID)
	if err != nil {
		return err
	}
	if err := profile.requireProcess(0); err != nil {
		return err
	}
	return profile.run(ctx, path, concurrency, handle)
}

func (p socketProfile) run(ctx context.Context, path string, concurrency int, handle Handler) error {
	if !validPath(path) || concurrency < 1 || concurrency > maxConnections || handle == nil {
		return ErrConfiguration
	}
	workCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var workers sync.WaitGroup
	for range concurrency {
		workers.Go(func() {
			if err := p.workLoop(workCtx, path, handle); err != nil {
				cancel(err)
			}
		})
	}
	workers.Wait()
	if err := ctx.Err(); err != nil {
		return err
	}
	return context.Cause(workCtx)
}

func (p socketProfile) workLoop(ctx context.Context, path string, handle Handler) error {
	const minBackoff, maxBackoff = 100 * time.Millisecond, 2 * time.Second
	backoff := minBackoff
	for ctx.Err() == nil {
		dialCtx, cancel := context.WithTimeout(ctx, time.Second)
		conn, err := p.dial(dialCtx, path)
		cancel()
		if p.node() {
			err = nodePathError(err)
			if errors.Is(err, ErrConfiguration) {
				return err
			}
		}
		if err == nil && runJob(ctx, conn, handle) {
			backoff = minBackoff
			continue
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
		backoff = min(2*backoff, maxBackoff)
	}
	return nil
}

const (
	confirmAvailable = iota
	confirmCalling
	confirmSucceeded
	confirmRejected
	handlerFinished
)

func runJob(parent context.Context, conn *net.UnixConn, handle Handler) bool {
	defer conn.Close()
	// Allow the API to send the idle frame or a job near the idle limit.
	if conn.SetDeadline(time.Now().Add(idleTimeout+exchangeTimeout)) != nil {
		return false
	}
	s := startSession(parent, conn, true)
	defer s.cancel()
	message, err := s.receive(parent)
	if err != nil {
		return false
	}
	switch message.kind {
	case idleExpired:
		return true
	case job, jobWithConfirm:
	default:
		return false
	}
	deadline := time.Unix(0, int64(binary.BigEndian.Uint64(message.body[:deadlineSize])))
	remaining := time.Until(deadline)
	if remaining <= 0 || remaining > exchangeTimeout || conn.SetDeadline(deadline) != nil {
		return false
	}
	ctx, cancel := context.WithDeadline(s.ctx, deadline)
	defer cancel()
	stop := context.AfterFunc(ctx, s.cancel)
	defer stop()
	var state atomic.Int32
	var confirm Confirm
	if message.kind == jobWithConfirm {
		confirm = func(call context.Context, value string, digest [32]byte) (string, time.Time, time.Time, error) {
			if !state.CompareAndSwap(confirmAvailable, confirmCalling) {
				return "", time.Time{}, time.Time{}, ErrUnavailable
			}
			confirmation, issued, expires, err := requestConfirmation(ctx, call, s, value, digest)
			if err != nil {
				state.CompareAndSwap(confirmCalling, confirmRejected)
				return "", time.Time{}, time.Time{}, err
			}
			if !state.CompareAndSwap(confirmCalling, confirmSucceeded) {
				return "", time.Time{}, time.Time{}, ErrUnavailable
			}
			return confirmation, issued, expires, nil
		}
	}
	if ctx.Err() != nil {
		return false
	}
	response, err := handle(ctx, message.body[deadlineSize:], confirm)
	confirmation := state.Swap(handlerFinished)
	if confirmation == confirmCalling || ctx.Err() != nil {
		return false
	}
	kind := byte(result)
	if err != nil || len(response) > maxResponseSize || (confirm != nil && confirmation != confirmSucceeded) {
		kind, response = resultFailed, nil
	}
	if writeFrame(conn, kind, response) != nil {
		return false
	}
	// Keep the stream alive until the API receives the result and closes it.
	_, _ = s.receive(ctx)
	return true
}

func requestConfirmation(ctx, call context.Context, s *session, value string, digest [32]byte) (string, time.Time, time.Time, error) {
	if err := call.Err(); err != nil {
		return "", time.Time{}, time.Time{}, err
	}
	if ctx.Err() != nil || len(value) > maxRequestSize-digestSize {
		return "", time.Time{}, time.Time{}, ErrUnavailable
	}
	stop := context.AfterFunc(call, s.cancel)
	defer stop()
	request := make([]byte, 0, digestSize+len(value))
	request = append(request, digest[:]...)
	if call.Err() != nil || ctx.Err() != nil || writeFrame(s.conn, confirmRequest, append(request, value...)) != nil {
		return "", time.Time{}, time.Time{}, ErrUnavailable
	}
	message, err := s.receive(ctx)
	if err != nil {
		return "", time.Time{}, time.Time{}, err
	}
	if err := call.Err(); err != nil {
		return "", time.Time{}, time.Time{}, err
	}
	switch message.kind {
	case confirmOK:
		return decodeConfirmation(message.body)
	case confirmFailed:
		return "", time.Time{}, time.Time{}, ErrRemote
	default:
		s.cancel()
		return "", time.Time{}, time.Time{}, ErrUnavailable
	}
}

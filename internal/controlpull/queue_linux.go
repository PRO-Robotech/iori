// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controlpull

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"syscall"
	"time"
)

const (
	maxConnections  = 32
	exchangeTimeout = 10 * time.Second
	idleTimeout     = time.Minute
)

type Queue struct {
	ctx      context.Context
	cancel   context.CancelFunc
	dir      *os.File
	listener *net.UnixListener
	address  string
	socket   os.FileInfo
	profile  socketProfile
	jobs     chan *exchange
	admitted chan struct{}
	close    sync.Once
	closeErr error
}

type exchange struct {
	ctx     context.Context
	request []byte
	confirm Confirm
	done    chan outcome
}

type outcome struct {
	response []byte
	err      error
}

// Listen owns the socket until Close or until ctx is canceled. The enclosing
// volume must already exist. The socket directory can survive an API restart.
func Listen(ctx context.Context, path string) (*Queue, error) {
	return listen(ctx, path, idleTimeout)
}

// ListenNode owns a local socket for a root node controller with the configured
// effective GID. The API must run with the configured effective UID and GID.
func ListenNode(ctx context.Context, path string, apiUID, groupID uint32) (*Queue, error) {
	profile, err := nodeSocketProfile(apiUID, groupID)
	if err != nil {
		return nil, err
	}
	if err := profile.requireProcess(apiUID); err != nil {
		return nil, err
	}
	q, err := profile.listen(ctx, path, idleTimeout)
	return q, nodePathError(err)
}

func listen(ctx context.Context, path string, idle time.Duration) (*Queue, error) {
	return (socketProfile{apiUID: uint32(os.Geteuid())}).listen(ctx, path, idle)
}

func (p socketProfile) listen(ctx context.Context, path string, idle time.Duration) (*Queue, error) {
	if !validPath(path) {
		return nil, ErrConfiguration
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dir, err := p.openDirectory(path, true)
	if err != nil {
		return nil, err
	}
	ready := false
	defer func() {
		if !ready {
			_ = dir.Close()
		}
	}()
	address := socketAddress(dir, path)
	if len(address) > 107 {
		return nil, ErrConfiguration
	}
	if err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, fmt.Errorf("lock local controller socket directory: %w", err)
	}
	listener, socket, err := p.bindSocket(ctx, dir, address)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	q := &Queue{
		ctx:      ctx,
		cancel:   cancel,
		dir:      dir,
		listener: listener,
		address:  address,
		socket:   socket,
		profile:  p,
		jobs:     make(chan *exchange),
		admitted: make(chan struct{}, maxConnections),
	}
	ready = true
	context.AfterFunc(ctx, func() { _ = q.Close() })
	go q.accept(idle)
	return q, nil
}

func (q *Queue) Close() error {
	q.close.Do(func() {
		q.cancel()
		q.closeErr = errors.Join(q.listener.Close(), q.profile.unlinkSocket(q.address, q.socket), q.dir.Close())
	})
	return q.closeErr
}

// Exchange admits a job for one waiting worker. Its deadline includes time
// spent waiting for a worker and any confirmation performed during the job.
func (q *Queue) Exchange(ctx context.Context, request []byte, confirm Confirm) ([]byte, error) {
	if len(request) > maxRequestSize {
		return nil, ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, exchangeTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if q.ctx.Err() != nil {
		return nil, ErrClosed
	}
	select {
	case q.admitted <- struct{}{}:
		defer func() { <-q.admitted }()
	default:
		return nil, ErrBusy
	}
	work := &exchange{ctx: ctx, request: append([]byte(nil), request...), confirm: confirm, done: make(chan outcome, 1)}
	select {
	case <-q.ctx.Done():
		return nil, ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	case q.jobs <- work:
	}
	select {
	case <-q.ctx.Done():
		return nil, ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	case result := <-work.done:
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if q.ctx.Err() != nil {
			return nil, ErrClosed
		}
		return result.response, result.err
	}
}

func (q *Queue) accept(idle time.Duration) {
	slots := make(chan struct{}, maxConnections)
	controllerUID := q.profile.apiUID
	if q.profile.node() {
		controllerUID = 0
	}
	for {
		conn, err := q.listener.AcceptUnix()
		if err != nil {
			_ = q.Close()
			return
		}
		if !q.profile.peerMatches(conn, controllerUID) {
			_ = conn.Close()
			continue
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				q.serve(conn, idle)
			}()
		default:
			_ = conn.Close()
		}
	}
}

func (q *Queue) serve(conn *net.UnixConn, idle time.Duration) {
	defer conn.Close()
	timer := time.NewTimer(idle)
	defer timer.Stop()
	s := startSession(q.ctx, conn, false)
	defer s.cancel()
	select {
	case <-s.ctx.Done():
	case <-s.frames:
		// The worker has nothing to send until the API gives it a job.
	case <-timer.C:
		if conn.SetDeadline(time.Now().Add(exchangeTimeout)) == nil && writeFrame(conn, idleExpired, nil) == nil {
			// Let the worker receive the signal before it closes the stream.
			_, _ = s.receive(q.ctx)
		}
	case work := <-q.jobs:
		response, err := transfer(s, work)
		work.done <- outcome{response: response, err: err}
	}
}

func transfer(s *session, work *exchange) ([]byte, error) {
	ctx, cancel := context.WithCancel(work.ctx)
	defer cancel()
	stopPeer := context.AfterFunc(s.ctx, cancel)
	defer stopPeer()
	stopExchange := context.AfterFunc(work.ctx, s.cancel)
	defer stopExchange()
	if ctx.Err() != nil || s.ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	select {
	case <-s.frames:
		return nil, ErrUnavailable
	default:
	}
	deadline, _ := ctx.Deadline()
	if s.conn.SetDeadline(deadline) != nil {
		return nil, ErrUnavailable
	}
	request := make([]byte, deadlineSize, deadlineSize+len(work.request))
	binary.BigEndian.PutUint64(request, uint64(deadline.UnixNano()))
	kind := byte(job)
	if work.confirm != nil {
		kind = jobWithConfirm
	}
	if writeFrame(s.conn, kind, append(request, work.request...)) != nil {
		return nil, ErrUnavailable
	}
	message, err := s.receive(ctx)
	if err != nil {
		return nil, err
	}
	confirmed := false
	if message.kind == confirmRequest {
		if work.confirm == nil || ctx.Err() != nil || s.ctx.Err() != nil {
			return nil, ErrUnavailable
		}
		var digest [digestSize]byte
		copy(digest[:], message.body[:digestSize])
		value, issued, expires, err := work.confirm(ctx, string(message.body[digestSize:]), digest)
		if ctx.Err() != nil || s.ctx.Err() != nil {
			return nil, ErrUnavailable
		}
		kind := byte(confirmFailed)
		var body []byte
		if err == nil {
			body, err = encodeConfirmation(value, issued, expires)
			if err == nil {
				kind = confirmOK
			}
		}
		if writeFrame(s.conn, kind, body) != nil {
			return nil, ErrUnavailable
		}
		confirmed = kind == confirmOK
		message, err = s.receive(ctx)
		if err != nil {
			return nil, err
		}
	}
	switch message.kind {
	case result:
		if work.confirm != nil && !confirmed {
			return nil, ErrUnavailable
		}
		return message.body, nil
	case resultFailed:
		return nil, ErrRemote
	default:
		return nil, ErrUnavailable
	}
}

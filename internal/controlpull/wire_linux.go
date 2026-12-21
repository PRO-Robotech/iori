// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controlpull

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"time"
)

const (
	// One controller proof can carry 32 distinct ACL paths of up to 2048 bytes,
	// plus their capabilities, the WAL head and the bounded request envelope.
	maxRequestSize  = 80 << 10
	maxResponseSize = 2 << 20
	deadlineSize    = 8
	digestSize      = 32
)

const (
	job = 1 + iota
	jobWithConfirm
	confirmRequest
	confirmOK
	confirmFailed
	result
	resultFailed
	idleExpired
)

type frame struct {
	kind byte
	body []byte
}

// Incoming frames are checked before allocating or reading their bodies. The
// direction is fixed for the lifetime of the stream.
func readFrame(reader io.Reader, fromAPI bool) (frame, error) {
	var header [5]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return frame{}, err
	}
	kind := header[0]
	size := binary.BigEndian.Uint32(header[1:])
	var valid bool
	if fromAPI {
		switch kind {
		case job, jobWithConfirm:
			valid = size >= deadlineSize && size <= maxRequestSize+deadlineSize
		case confirmOK:
			valid = size >= 2 && size <= maxResponseSize
		case confirmFailed, idleExpired:
			valid = size == 0
		}
	} else {
		switch kind {
		case confirmRequest:
			valid = size >= digestSize && size <= maxRequestSize
		case result:
			valid = size <= maxResponseSize
		case resultFailed:
			valid = size == 0
		}
	}
	if !valid {
		return frame{}, ErrUnavailable
	}
	body := make([]byte, int(size))
	if _, err := io.ReadFull(reader, body); err != nil {
		return frame{}, err
	}
	return frame{kind: kind, body: body}, nil
}

func writeFrame(conn *net.UnixConn, kind byte, body []byte) error {
	var header [5]byte
	header[0] = kind
	binary.BigEndian.PutUint32(header[1:], uint32(len(body)))
	if _, err := conn.Write(header[:]); err != nil {
		return err
	}
	if len(body) == 0 {
		return nil
	}
	_, err := conn.Write(body)
	return err
}

// session reads while an exchange waits for work or runs user callbacks, so a
// hung-up peer cancels the exchange even while it has no pending reads.
type session struct {
	ctx    context.Context
	cancel context.CancelFunc
	conn   *net.UnixConn
	frames chan frame
}

func startSession(parent context.Context, conn *net.UnixConn, fromAPI bool) *session {
	ctx, cancel := context.WithCancel(parent)
	s := &session{ctx: ctx, cancel: cancel, conn: conn, frames: make(chan frame, 1)}
	context.AfterFunc(ctx, func() { _ = conn.Close() })
	go func() {
		defer cancel()
		for {
			message, err := readFrame(conn, fromAPI)
			if err != nil {
				return
			}
			select {
			case s.frames <- message:
			default:
				return
			}
		}
	}()
	return s
}

func (s *session) receive(ctx context.Context) (frame, error) {
	select {
	case <-ctx.Done():
		return frame{}, ctx.Err()
	case <-s.ctx.Done():
		return frame{}, ErrUnavailable
	case message := <-s.frames:
		if err := ctx.Err(); err != nil {
			return frame{}, err
		}
		if s.ctx.Err() != nil {
			return frame{}, ErrUnavailable
		}
		return message, nil
	}
}

func encodeConfirmation(value string, issued, expires time.Time) ([]byte, error) {
	first, err := issued.MarshalBinary()
	if err != nil {
		return nil, err
	}
	second, err := expires.MarshalBinary()
	if err != nil {
		return nil, err
	}
	if len(value) > maxResponseSize-2-len(first)-len(second) {
		return nil, ErrUnavailable
	}
	body := make([]byte, 0, 2+len(first)+len(second)+len(value))
	body = append(body, byte(len(first)), byte(len(second)))
	body = append(body, first...)
	body = append(body, second...)
	return append(body, value...), nil
}

func decodeConfirmation(body []byte) (string, time.Time, time.Time, error) {
	start := 2 + int(body[0])
	end := start + int(body[1])
	var issued, expires time.Time
	if end > len(body) || issued.UnmarshalBinary(body[2:start]) != nil || expires.UnmarshalBinary(body[start:end]) != nil {
		return "", time.Time{}, time.Time{}, ErrUnavailable
	}
	return string(body[end:]), issued, expires, nil
}

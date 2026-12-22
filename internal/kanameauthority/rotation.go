// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kanameauthority

import (
	"bytes"
	"context"
	"crypto/tls"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

type authorityConnection interface {
	Invoke(context.Context, string, any, any, ...grpc.CallOption) error
	Close() error
}

type rotatingConnection struct {
	mu        sync.Mutex
	peer      Peer
	clientURI string
	current   *authorityGeneration
	closed    bool
}

type authorityGeneration struct {
	conn           *grpc.ClientConn
	config         *tls.Config
	clientDeadline time.Time
	deadline       ownerhttp.TrustDeadline
	retired        atomic.Bool
}

func scopedConnection(peer Peer) (authorityConnection, error) {
	if peer.ReadTLS == nil {
		trust, deadline, err := pinnedTLS(peer)
		if err != nil {
			return nil, err
		}
		conn, err := ownerConn(peer.Address, newMutualTLS(trust, deadline))
		if err != nil {
			return nil, errPeer
		}
		return conn, nil
	}
	if peer.TLS != nil {
		return nil, errPeer
	}
	conn := &rotatingConnection{peer: peer}
	if _, err := conn.load(); err != nil {
		return nil, err
	}
	return conn, nil
}

func (c *rotatingConnection) load() (*authorityGeneration, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, errTLS
	}
	snapshot, deadline, err := c.peer.ReadTLS()
	if err != nil || !time.Now().Before(deadline) {
		_ = c.retire()
		return nil, errTLS
	}
	peer := Peer{Address: c.peer.Address, PeerURI: c.peer.PeerURI, TLS: snapshot}
	trust, expiry, err := pinnedTLS(peer)
	if err != nil {
		_ = c.retire()
		return nil, err
	}
	uri := trust.Certificates[0].Leaf.URIs[0].String()
	if c.clientURI != "" && c.clientURI != uri {
		_ = c.retire()
		return nil, errTLS
	}
	if expiry.Before(deadline) {
		deadline = expiry
	}
	current := c.current
	if current != nil && current.valid() && current.clientDeadline.Equal(deadline) &&
		current.config.RootCAs.Equal(trust.RootCAs) &&
		slices.EqualFunc(current.config.Certificates[0].Certificate, trust.Certificates[0].Certificate, bytes.Equal) {
		return current, nil
	}
	_ = c.retire()
	next := &authorityGeneration{config: trust, clientDeadline: deadline}
	next.deadline.Shorten(deadline)
	transport := newMutualTLS(trust, deadline)
	transport.generation = next
	next.conn, err = ownerConn(peer.Address, transport)
	if err != nil {
		return nil, errPeer
	}
	c.current, c.clientURI = next, uri
	return next, nil
}

func (c *rotatingConnection) Invoke(ctx context.Context, method string, request, reply any, options ...grpc.CallOption) error {
	generation, err := c.load()
	if err != nil {
		return status.Error(codes.Unavailable, errTLS.Error())
	}
	ctx, cancel := context.WithDeadline(ctx, generation.deadline.Time())
	defer cancel()
	err = generation.conn.Invoke(ctx, method, request, reply, options...)
	if !generation.valid() {
		return status.Error(codes.Unavailable, errTLS.Error())
	}
	return err
}

func (c *rotatingConnection) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	return c.retire()
}

func (c *rotatingConnection) retire() error {
	if c.current == nil {
		return nil
	}
	current := c.current
	c.current = nil
	current.retired.Store(true)
	return current.conn.Close()
}

func (g *authorityGeneration) valid() bool {
	return !g.retired.Load() && time.Now().Before(g.deadline.Time())
}

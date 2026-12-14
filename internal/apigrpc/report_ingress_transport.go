// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apigrpc

import (
	"errors"
	"net"
	"net/http"
	"sync"

	"google.golang.org/grpc"
)

type privateIngress struct {
	*http.Server

	mu         sync.Mutex
	listener   net.Listener
	acceptDone chan struct{}
	closing    bool
	pending    map[net.Conn]struct{}
	handshakes sync.WaitGroup
}

func (i *privateIngress) serve(listener net.Listener) error {
	i.mu.Lock()
	if i.closing || i.listener != nil {
		i.mu.Unlock()
		_ = listener.Close()
		return grpc.ErrServerStopped
	}
	acceptDone := make(chan struct{})
	i.listener, i.acceptDone = listener, acceptDone
	i.mu.Unlock()

	err := i.ServeTLS(listener, "", "")
	close(acceptDone)
	i.mu.Lock()
	closing := i.closing
	i.mu.Unlock()
	if errors.Is(err, http.ErrServerClosed) || closing && errors.Is(err, net.ErrClosed) {
		return grpc.ErrServerStopped
	}
	return err
}

func (i *privateIngress) stopAccepting() {
	i.mu.Lock()
	i.closing = true
	listener, acceptDone := i.listener, i.acceptDone
	i.mu.Unlock()
	if listener != nil {
		_ = listener.Close()
		// Serve returns only after the last accepted connection has reported
		// StateNew. Graceful shutdown can now wait without racing new handshakes.
		<-acceptDone
	}
}

func (i *privateIngress) handshakeState(conn net.Conn, state http.ConnState) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if state == http.StateNew {
		i.pending[conn] = struct{}{}
		i.handshakes.Add(1)
		return
	}
	// Go 1.26 HTTP/2 reports StateActive after the client preface, even
	// when the client sends no RPC. A failed handshake reports StateClosed.
	if _, exists := i.pending[conn]; exists {
		delete(i.pending, conn)
		i.handshakes.Done()
	}
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"
)

// ServeOwner runs an installed owner TLS listener and drains active calls on
// cancellation before the caller releases its upstream connections.
func ServeOwner(ctx context.Context, server *http.Server, name string) error {
	return serveOwner(ctx, server, name, func() error {
		return server.ListenAndServeTLS("", "")
	})
}

// ServeBoundOwner uses a listener acquired before opening an owner's worker.
// It closes the listener on all exits, including an already canceled startup.
func ServeBoundOwner(ctx context.Context, listener net.Listener, server *http.Server, name string) error {
	defer listener.Close()
	return serveOwner(ctx, server, name, func() error {
		return server.ServeTLS(listener, "", "")
	})
}

func serveOwner(ctx context.Context, server *http.Server, name string, serve func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- serve() }()
	select {
	case err := <-done:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("could not serve the %s mTLS listener", name)
	case <-ctx.Done():
		grace, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(grace); err != nil {
			_ = server.Close()
			return fmt.Errorf("%s shutdown timed out", name)
		}
		return nil
	}
}

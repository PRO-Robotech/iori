// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controllertarget

import (
	"context"
	"regexp"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/controllertransport"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

var targetEnvironment = regexp.MustCompile(`^ien-[0-9a-hjkmnp-tv-z]{17}$`)

// Config binds the trusted executor to one private Iori gRPC origin and peer.
type Config = controllertransport.Config

// Client reads the current target as the installed controller identity.
type Client struct {
	conn         *grpc.ClientConn
	targets      ioriv1.InternalControllerServiceClient
	controllerID string
	accountID    string
	timeout      time.Duration
}

// Open configures a connection to the exact private listener. Dialing begins
// when the first GetTarget call is made.
func Open(cfg Config) (*Client, error) {
	conn, err := controllertransport.Open(cfg, controllertransport.ReadTarget)
	if err != nil {
		return nil, err
	}
	return &Client{
		conn: conn, targets: ioriv1.NewInternalControllerServiceClient(conn),
		controllerID: cfg.ControllerID, accountID: cfg.AccountID, timeout: cfg.Timeout,
	}, nil
}

// BoundController returns the installation's controller service account and Account IDs.
func (c *Client) BoundController() (controllerID, accountID string) {
	if c == nil {
		return "", ""
	}
	return c.controllerID, c.accountID
}

// GetTarget reads one Environment through the authenticated private RPC.
func (c *Client) GetTarget(ctx context.Context, environmentID string) (*ioriv1.ControllerTarget, error) {
	if !targetEnvironment.MatchString(environmentID) {
		return nil, status.Error(codes.InvalidArgument, "invalid Environment ID")
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	// An executor request may carry its own unrelated credentials and headers.
	// The private Iori call receives only its dedicated transport credential.
	ctx = metadata.NewIncomingContext(ctx, nil)
	ctx = metadata.NewOutgoingContext(ctx, nil)
	target, err := c.targets.GetTarget(ctx, &ioriv1.GetTargetRequest{EnvironmentId: environmentID})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, status.Error(status.Code(err), "private GetTarget failed")
	}
	if target.GetTarget().GetAddress().GetEnvironmentId() != environmentID {
		return nil, status.Error(codes.DataLoss, "private GetTarget returned a different Environment")
	}
	return target, nil
}

// Close releases the underlying gRPC connection.
func (c *Client) Close() error { return c.conn.Close() }

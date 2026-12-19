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

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/controllertransport"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

var (
	// This private sentinel never contains peer error details. It is only
	// produced on a failed, empty V20 read in native discovery.
	errDiscoveryConflict = status.Error(codes.Aborted, "private GetTarget failed")
	targetEnvironment    = regexp.MustCompile(`^ien-[0-9a-hjkmnp-tv-z]{17}$`)
	targetApplication    = regexp.MustCompile(`^iap-[0-9a-hjkmnp-tv-z]{17}$`)
)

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
	return openClient(cfg, controllertransport.ReadTarget)
}

// CoordinatorClient reads the assigned targets of an external controller.
// Effect owners continue to use the connection restricted to GetTarget.
type CoordinatorClient struct{ *Client }

// OpenCoordinator opens the read connection for assigned target discovery.
func OpenCoordinator(cfg Config) (*CoordinatorClient, error) {
	client, err := openClient(cfg, controllertransport.ReadAssignedTargets)
	if err != nil {
		return nil, err
	}
	return &CoordinatorClient{Client: client}, nil
}

func openClient(cfg Config, access controllertransport.Access) (*Client, error) {
	conn, err := controllertransport.Open(cfg, access)
	if err != nil {
		return nil, err
	}
	return &Client{
		conn: conn, targets: ioriv1.NewInternalControllerServiceClient(conn),
		controllerID: cfg.ControllerID, accountID: cfg.AccountID, timeout: cfg.Timeout,
	}, nil
}

// ListAssignedProjects reads one page of Projects assigned to the current
// authenticated controller and authorized by Iori for that identity.
func (c *CoordinatorClient) ListAssignedProjects(ctx context.Context, request *ioriv1.ListAssignedProjectsRequest) (*ioriv1.ListAssignedProjectsResponse, error) {
	ctx, cancel := c.callContext(ctx)
	defer cancel()
	page, err := c.targets.ListAssignedProjects(ctx, request)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, controllertransport.RedactStatus(err, "private ListAssignedProjects failed")
	}
	if page == nil {
		return nil, status.Error(codes.DataLoss, "private ListAssignedProjects returned no page")
	}
	return page, nil
}

// ListTargets reads one page of the installed controller's current assignments.
func (c *CoordinatorClient) ListTargets(ctx context.Context, request *ioriv1.ListTargetsRequest) (*ioriv1.ListTargetsResponse, error) {
	projectID := request.GetProjectId()
	if !jwsv1.ValidID(projectID) {
		return nil, status.Error(codes.InvalidArgument, "invalid Project ID")
	}
	ctx, cancel := c.callContext(ctx)
	defer cancel()
	page, err := readWithQuotaRetry(ctx, discoveryRead(ctx), func() (*ioriv1.ListTargetsResponse, error) {
		return c.targets.ListTargets(ctx, request)
	})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, controllertransport.RedactStatus(err, "private ListTargets failed")
	}
	if page == nil {
		return nil, status.Error(codes.DataLoss, "private ListTargets returned no page")
	}
	var accountID, previousEnvironment string
	for i, target := range page.GetTargets() {
		address := target.GetAddress()
		if i == 0 {
			accountID = address.GetAccountId()
		}
		environmentID := address.GetEnvironmentId()
		if address.GetProjectId() != projectID || !jwsv1.ValidID(address.GetAccountId()) ||
			address.GetAccountId() != accountID || !targetApplication.MatchString(address.GetApplicationId()) ||
			!targetEnvironment.MatchString(environmentID) || environmentID <= previousEnvironment ||
			target.GetGeneration() <= 0 || (target.GetMode() != "pending_barrier" && target.GetMode() != "active") ||
			(target.Revision != nil && target.GetRevision() <= 0) {
			return nil, status.Error(codes.DataLoss, "private ListTargets returned an invalid target")
		}
		previousEnvironment = environmentID
	}
	return page, nil
}

// GetTarget reads one Environment with the controller API's typed errors.
func (c *CoordinatorClient) GetTarget(ctx context.Context, environmentID string) (*ioriv1.ControllerTarget, error) {
	return c.getTarget(ctx, environmentID, true)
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
	return c.getTarget(ctx, environmentID, false)
}

func (c *Client) getTarget(ctx context.Context, environmentID string, typedErrors bool) (*ioriv1.ControllerTarget, error) {
	if !targetEnvironment.MatchString(environmentID) {
		return nil, status.Error(codes.InvalidArgument, "invalid Environment ID")
	}
	managed, _ := ctx.Value(managedHTTPSReadKey{}).(managedHTTPSReads)
	_, bounded := ctx.Deadline()
	scoped := bounded && managed.environment == environmentID
	ctx, cancel := c.callContext(ctx)
	defer cancel()
	request := &ioriv1.GetTargetRequest{EnvironmentId: environmentID}
	target, err := readWithQuotaRetry(ctx, scoped || discoveryRead(ctx), func() (*ioriv1.ControllerTarget, error) {
		if scoped && managed.pacer != nil {
			if err := managed.pacer.wait(ctx); err != nil {
				return nil, err
			}
		}
		return c.targets.GetTarget(ctx, request)
	})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		if typedErrors {
			return nil, controllertransport.RedactStatus(err, "private GetTarget failed")
		}
		if target == nil && bounded && discoveryRead(ctx) {
			if rpc, ok := err.(interface{ GRPCStatus() *status.Status }); ok && apierror.IsAssignmentConflict(rpc.GRPCStatus()) {
				return nil, errDiscoveryConflict
			}
		}
		return nil, status.Error(status.Code(err), "private GetTarget failed")
	}
	if target.GetTarget().GetAddress().GetEnvironmentId() != environmentID {
		return nil, status.Error(codes.DataLoss, "private GetTarget returned a different Environment")
	}
	return target, nil
}

func (c *Client) callContext(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	// Forward only the dedicated transport credential.
	return metadata.NewOutgoingContext(metadata.NewIncomingContext(ctx, nil), nil), cancel
}

// Close releases the underlying gRPC connection.
func (c *Client) Close() error { return c.conn.Close() }

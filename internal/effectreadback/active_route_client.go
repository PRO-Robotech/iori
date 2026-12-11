// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

const activeCaptureItemID = "active-route"

// ActiveRouteClient invokes the controller's authenticated capture operation
// on the active route owner. It does not accept an existing snapshot selector.
type ActiveRouteClient struct {
	scope    routeledger.Scope
	endpoint string
	owner    *ownerhttp.Client
}

// NewActiveRouteClient pins the private owner and the public HTTPS endpoint
// expected in its evidence. The public endpoint is only an identity here.
func NewActiveRouteClient(scope routeledger.Scope, endpoint string, config ownerhttp.Config) (*ActiveRouteClient, error) {
	if !scope.Valid() || !validReadbackEndpoint(endpoint) || config.Timeout < 0 || config.Timeout > 10*time.Second {
		return nil, errOwnerConfig
	}
	if config.Timeout == 0 {
		config.Timeout = 2 * time.Second
	}
	config.Path, config.MinTLSVersion = workloadReadbackPath, tls.VersionTLS13
	config.RequestLimit, config.ResponseLimit = maxOwnerBodyBytes, maxOwnerBodyBytes
	owner, err := ownerhttp.New(config)
	if err != nil {
		return nil, err
	}
	return &ActiveRouteClient{scope: scope, endpoint: endpoint, owner: owner}, nil
}

// CaptureActive issues one operation with the supplied request ID. The
// installed collector can replay a previously committed capture for that ID.
func (c *ActiveRouteClient) CaptureActive(ctx context.Context, query routeledger.ActiveQuery,
	controllerID, requestID string) (statusevidence.ReadEvidence, error) {
	if c == nil || c.owner == nil || query.Scope != c.scope || !query.Valid() || !componentIDPattern.MatchString(query.ComponentID) ||
		!referencePattern.MatchString(controllerID) || !wireIDPattern.MatchString(requestID) {
		return statusevidence.ReadEvidence{}, errMalformedEvidence
	}
	scope, err := newWireScope(query.Scope.InstallationID, statusevidence.Scope{
		Address: query.Scope.Address, AssignmentGeneration: query.Generation, SpecRevision: query.Revision, ProtectedTargetsDigest: query.TargetsDigest,
	})
	if err != nil {
		return statusevidence.ReadEvidence{}, err
	}
	snapshotID, err := activeCaptureSnapshotID(query.Scope, controllerID, requestID, activeCaptureItemID)
	if err != nil {
		return statusevidence.ReadEvidence{}, errMalformedEvidence
	}
	item := wireItem{ItemID: activeCaptureItemID, Target: store.FenceTarget{Kind: "routes", TargetID: query.Scope.TargetID},
		Kind: statusevidence.KindRoute, Selector: activeRouteSelector{
			Ref: selectorRef{ID: query.Scope.RouteID, Version: query.Scope.RouteVersion}, ComponentID: query.ComponentID,
		}}
	packet := wireRequest{Version: 1, RequestID: requestID, Scope: scope, Items: []wireItem{item}}
	body, err := json.Marshal(packet)
	if err != nil {
		return statusevidence.ReadEvidence{}, errMalformedEvidence
	}
	raw, err := c.owner.Post(ctx, body)
	if err != nil || ctx.Err() != nil {
		return statusevidence.ReadEvidence{}, errOwnerUnavailable
	}
	reply, err := decodeResponse(raw, packet)
	if err != nil {
		return statusevidence.ReadEvidence{}, err
	}
	result := reply.Results[0]
	if result.ItemID != item.ItemID || result.Kind != item.Kind || result.Target != item.Target {
		return statusevidence.ReadEvidence{}, errMalformedEvidence
	}
	if result.Result == statusevidence.Unavailable && result.Value == nil {
		return statusevidence.ReadEvidence{}, errOwnerUnavailable
	}
	if result.Result != statusevidence.Confirmed {
		return statusevidence.ReadEvidence{}, errMalformedEvidence
	}
	readItem := statusevidence.ReadItem{ID: item.ItemID, Kind: item.Kind, ComponentID: query.ComponentID,
		RouteID: query.Scope.RouteID, RouteVersion: query.Scope.RouteVersion, SnapshotID: snapshotID}
	evidence := statusevidence.ReadEvidence{ID: item.ItemID, Kind: item.Kind, Target: item.Target, Result: result.Result}
	if err := decodeValue(result.Value, readItem, &evidence); err != nil || !c.matchesCapture(query, evidence) {
		return statusevidence.ReadEvidence{}, errMalformedEvidence
	}
	return evidence, nil
}

func (c *ActiveRouteClient) matchesCapture(query routeledger.ActiveQuery, evidence statusevidence.ReadEvidence) bool {
	route := evidence.Route
	if route == nil || route.Endpoint != c.endpoint || route.InstalledFence == nil ||
		route.InstalledFence.Generation != query.Generation || route.InstalledFence.Revision != query.Revision ||
		!validSnapshotTime(evidence.ValidFrom) || !evidence.ValidThrough.Equal(evidence.MeasuredAt) ||
		evidence.ReadAt.After(time.Now().Add(statusevidence.MaxFutureSkew)) {
		return false
	}
	probe := route.Probe
	if probe == nil || !probe.TLSVerified || probe.HTTPStatus < http.StatusOK || probe.HTTPStatus >= http.StatusMultipleChoices ||
		probe.StartedAt.Before(evidence.ValidFrom) || probe.CompletedAt.After(evidence.ValidThrough) {
		return false
	}
	for _, destination := range route.Destinations {
		if destination.Accepting && destination.Backend == probe.Backend {
			return true
		}
	}
	return false
}

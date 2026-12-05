// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package rolloutbridge

import (
	"context"
	"crypto/tls"
	"encoding/json"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/routeledger"
)

type PermitClient struct{ owner *ownerhttp.Client }

var _ PermitReader = (*PermitClient)(nil)

// NewPermitClient connects a workload owner to the pinned route owner.
func NewPermitClient(config ownerhttp.Config) (*PermitClient, error) {
	owner, err := newClient(config, PermitPath)
	if err != nil {
		return nil, err
	}
	return &PermitClient{owner: owner}, nil
}

func (c *PermitClient) ReadReservedSlotEdit(ctx context.Context, scope routeledger.Scope, fence routeledger.Fence,
	targetID, commandID, changeDigest string) (routeledger.SlotEdit, error) {
	request := permitRequest{Version: wireVersion, Scope: wireScope(scope), Fence: wireFence(fence),
		TargetID: targetID, CommandID: commandID, ChangeDigest: changeDigest}
	if !request.valid() {
		return routeledger.SlotEdit{}, routeledger.ErrInvalid
	}
	if c == nil {
		return routeledger.SlotEdit{}, routeledger.ErrUnavailable
	}
	var reply permitResponse
	if !exchange(ctx, c.owner, request, &reply) || !request.matches(reply) {
		return routeledger.SlotEdit{}, routeledger.ErrUnavailable
	}
	return reply.Edit.edit(), nil
}

type AppliedClient struct{ owner *ownerhttp.Client }

// NewAppliedClient connects an independent workload observer to the pinned route owner.
func NewAppliedClient(config ownerhttp.Config) (*AppliedClient, error) {
	owner, err := newClient(config, AppliedPath)
	if err != nil {
		return nil, err
	}
	return &AppliedClient{owner: owner}, nil
}

// ReadAppliedSlot returns the confirmed edit for the exact route, fence and workload target.
func (c *AppliedClient) ReadAppliedSlot(ctx context.Context, scope routeledger.Scope, fence routeledger.Fence,
	targetID string) (routeledger.SlotEdit, error) {
	request := appliedRequest{Version: wireVersion, Scope: wireScope(scope), Fence: wireFence(fence), TargetID: targetID}
	if !request.valid() {
		return routeledger.SlotEdit{}, routeledger.ErrInvalid
	}
	if c == nil {
		return routeledger.SlotEdit{}, routeledger.ErrUnavailable
	}
	var reply appliedResponse
	if !exchange(ctx, c.owner, request, &reply) || !request.matches(reply) {
		return routeledger.SlotEdit{}, routeledger.ErrUnavailable
	}
	return reply.Edit.edit(), nil
}

type SettlementClient struct{ owner *ownerhttp.Client }

var _ routeledger.SlotSettlementAuthority = (*SettlementClient)(nil)

// NewSettlementClient connects a route owner to the pinned workload owner.
func NewSettlementClient(config ownerhttp.Config) (*SettlementClient, error) {
	owner, err := newClient(config, SettlementPath)
	if err != nil {
		return nil, err
	}
	return &SettlementClient{owner: owner}, nil
}

func (c *SettlementClient) ConfirmSlotSettlement(ctx context.Context, scope routeledger.Scope, edit routeledger.SlotEdit) (routeledger.SlotEditResult, error) {
	request := settlementRequest{Version: wireVersion, Scope: wireScope(scope), Edit: wireEdit(edit)}
	if !request.valid() {
		return "", routeledger.ErrInvalid
	}
	if c == nil {
		return "", routeledger.ErrUnavailable
	}
	var reply settlementResponse
	if !exchange(ctx, c.owner, request, &reply) || reply.Version != wireVersion || request.Scope != reply.Scope ||
		request.Edit != reply.Edit || !validResult(reply.Result) {
		return "", routeledger.ErrUnavailable
	}
	return reply.Result, nil
}

func newClient(config ownerhttp.Config, path string) (*ownerhttp.Client, error) {
	config.Path = path
	config.MinTLSVersion = tls.VersionTLS13
	config.RequestLimit = maxBodyBytes
	config.ResponseLimit = maxBodyBytes
	if config.Timeout == 0 {
		config.Timeout = defaultTimeout
	}
	return ownerhttp.New(config)
}

func exchange(ctx context.Context, owner *ownerhttp.Client, request, reply any) bool {
	payload, err := json.Marshal(request)
	if err != nil {
		return false
	}
	raw, err := owner.Post(ctx, payload)
	return err == nil && decodeWire(raw, reply) && ctx.Err() == nil
}

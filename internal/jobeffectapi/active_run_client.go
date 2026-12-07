// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobeffectapi

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

// ActiveRunClient contacts only the installed owner of the exact Job target.
type ActiveRunClient struct {
	owner *ownerhttp.Client
}

var _ ActiveRunObserver = (*ActiveRunClient)(nil)

func NewActiveRunClient(config ownerhttp.Config) (*ActiveRunClient, error) {
	if (config.Path != "" && config.Path != ActiveRunPath) || config.Timeout < 0 || config.Timeout > 3*time.Second {
		return nil, jobledger.ErrInvalid
	}
	if config.Timeout == 0 {
		config.Timeout = defaultTimeout
	}
	config.Path, config.RequestLimit, config.ResponseLimit = ActiveRunPath, maxActiveRunBody, 1024
	config.MinTLSVersion = tls.VersionTLS13
	owner, err := ownerhttp.New(config)
	if err != nil {
		return nil, err
	}
	return &ActiveRunClient{owner: owner}, nil
}

func (c *ActiveRunClient) ObserveActiveRun(ctx context.Context, query jobledger.ActiveRunQuery) error {
	if !query.Gate.Open {
		return jobledger.ErrInvalid
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return jobledger.ErrUnavailable
	}
	gate, key := query.Gate, query.Key
	request := activeRunRequest{
		Version: version, RequestID: id.String(),
		OwnerID: gate.Scope.OwnerID, TargetID: gate.Scope.TargetID, ControllerID: gate.ControllerID,
		Pair: pairWire{Generation: decimal(gate.Pair.Generation), Revision: decimal(gate.Pair.Revision), TargetsDigest: gate.Pair.TargetsDigest},
		Key: activeRunKey{InstallationID: key.InstallationID, Address: activeRunAddress(key.Address),
			ComponentID: key.ComponentID, RunKey: key.RunKey},
		DefinitionDigest: query.DefinitionDigest, ChangeDigest: query.ChangeDigest,
		Slot: activeRunSlot(query.Slot), JobUID: query.JobUID,
	}
	if !jwsv1.ValidID(request.OwnerID) || !jwsv1.ValidID(request.TargetID) || !jwsv1.ValidID(request.ControllerID) ||
		gate.Pair.Generation < 1 || gate.Pair.Revision < 1 || !digestPattern.MatchString(gate.Pair.TargetsDigest) {
		return jobledger.ErrInvalid
	}
	if _, err := request.query(ActiveRunReaderConfig{Scope: gate.Scope, ControllerID: gate.ControllerID}); err != nil {
		return err
	}
	raw, err := json.Marshal(request)
	if err != nil {
		return jobledger.ErrUnavailable
	}
	payload, err := jcs.Transform(raw)
	if err != nil {
		return jobledger.ErrUnavailable
	}
	response, err := c.owner.Post(ctx, payload)
	var reply activeRunReply
	if err != nil || ctx.Err() != nil || !jwsv1.DecodeCanonical(response, &reply) || reply.Version != version ||
		reply.RequestID != request.RequestID || reply.Result != "confirmed" {
		return jobledger.ErrUnavailable
	}
	return nil
}

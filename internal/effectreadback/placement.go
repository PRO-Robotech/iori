// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

const placementPath = "/v1/resolve-read-targets"

type placementPost func(context.Context, []byte) ([]byte, error)

// PlacementClient resolves exact status selectors through the configured placement authority.
type PlacementClient struct {
	installation    string
	post            placementPost
	initialWorkload *initialWorkloadPlacement
}

var _ TargetResolver = (*PlacementClient)(nil)

type placementRequest struct {
	Version   int               `json:"version"`
	RequestID string            `json:"requestId"`
	Scope     wireScope         `json:"scope"`
	Items     []json.RawMessage `json:"items"`
}

type placementItem struct {
	ItemID         string `json:"itemId"`
	Kind           string `json:"kind"`
	Selector       any    `json:"selector"`
	SelectorDigest string `json:"selectorDigest,omitempty"`
}

type placementResponse struct {
	Version   int                  `json:"version"`
	RequestID string               `json:"requestId"`
	Scope     wireScope            `json:"scope"`
	Results   []placementSelection `json:"results"`
}

type placementSelection struct {
	ItemID         string            `json:"itemId"`
	SelectorDigest string            `json:"selectorDigest"`
	Target         store.FenceTarget `json:"target"`
	CoverageDigest *string           `json:"coverageDigest,omitempty"`
}

type expectedPlacement struct {
	index  int
	kind   string
	digest string
}

// NewPlacement pins the resolver endpoint and its request limits.
func NewPlacement(installation string, config ownerhttp.Config) (*PlacementClient, error) {
	if config.Timeout == 0 {
		config.Timeout = 2 * time.Second
	}
	if !wireIDPattern.MatchString(installation) || config.Timeout < 0 || config.Timeout > 3*time.Second {
		return nil, errors.New("invalid effect placement configuration")
	}
	config.Path = placementPath
	config.RequestLimit, config.ResponseLimit = maxOwnerBodyBytes, maxOwnerBodyBytes
	owner, err := ownerhttp.New(config)
	if err != nil {
		return nil, err
	}
	return &PlacementClient{installation: installation, post: owner.Post}, nil
}

func (c *PlacementClient) ResolveReadTargets(ctx context.Context, request statusevidence.ReadRequest) ([]TargetSelection, error) {
	if c == nil || ctx.Err() != nil {
		return nil, errUnresolvedTarget
	}
	scope, err := newWireScope(c.installation, request.Scope)
	if err != nil || len(request.Items) > maxBatchItems {
		return nil, errMalformedEvidence
	}
	targets, digest, ok := store.CanonicalFenceTargets(request.ProtectedTargets)
	if !ok || digest != scope.ProtectedTargetsDigest {
		return nil, errUnresolvedTarget
	}
	if len(request.Items) == 0 {
		return []TargetSelection{}, nil
	}
	if request.InitialJobComponent != "" {
		if c.initialWorkload == nil {
			return nil, errUnresolvedTarget
		}
		return c.initialWorkload.resolveInitialJob(scope, request)
	}
	if c.initialWorkload != nil && c.initialWorkload.applies(scope.Address) {
		return c.initialWorkload.resolveReadTargets(ctx, scope, request)
	}
	if c.post == nil {
		return nil, errUnresolvedTarget
	}

	requestID, err := uuid.NewRandom()
	if err != nil {
		return nil, errUnresolvedTarget
	}
	packet := placementRequest{
		Version: 1, RequestID: requestID.String(), Scope: scope,
		Items: make([]json.RawMessage, 0, len(request.Items)),
	}
	envelope, err := json.Marshal(packet)
	if err != nil {
		return nil, errMalformedEvidence
	}
	remaining := maxOwnerBodyBytes - len(envelope)
	expected := make(map[string]expectedPlacement, len(request.Items))
	for i, item := range request.Items {
		if ctx.Err() != nil {
			return nil, errUnresolvedTarget
		}
		if _, duplicate := expected[item.ID]; duplicate {
			return nil, errMalformedEvidence
		}
		selector, err := selectorFor(item, request.Scope.SpecRevision)
		if err != nil {
			return nil, err
		}
		raw, digest, err := marshalPlacementItem(selector)
		if err != nil || len(raw)+1 > remaining {
			return nil, errMalformedEvidence
		}
		remaining -= len(raw) + 1
		expected[item.ID] = expectedPlacement{index: i, kind: selector.Kind, digest: digest}
		packet.Items = append(packet.Items, raw)
	}
	payload, err := json.Marshal(packet)
	if err != nil {
		return nil, errMalformedEvidence
	}
	raw, err := c.post(ctx, payload)
	if err != nil {
		return nil, errUnresolvedTarget
	}

	var reply placementResponse
	if decodeObject(raw, &reply) != nil || reply.Version != packet.Version || reply.RequestID != packet.RequestID ||
		reply.Scope != packet.Scope || len(reply.Results) != len(expected) {
		return nil, errUnresolvedTarget
	}
	selections := make([]TargetSelection, len(expected))
	for _, row := range reply.Results {
		item, known := expected[row.ItemID]
		if !known || row.SelectorDigest != item.digest || row.Target.Kind != targetClass(item.kind) ||
			(row.CoverageDigest != nil) != (item.kind == statusevidence.KindRetiredWorkload) {
			return nil, errUnresolvedTarget
		}
		if _, found := slices.BinarySearchFunc(targets, row.Target, store.CompareFenceTargets); !found {
			return nil, errUnresolvedTarget
		}
		selection := TargetSelection{ItemID: row.ItemID, Target: row.Target}
		if row.CoverageDigest != nil {
			if !wireDigestPattern.MatchString(*row.CoverageDigest) {
				return nil, errUnresolvedTarget
			}
			selection.CoverageDigest = *row.CoverageDigest
		}
		selections[item.index] = selection
		delete(expected, row.ItemID)
	}
	if ctx.Err() != nil {
		return nil, errUnresolvedTarget
	}
	return selections, nil
}

func (p *initialWorkloadPlacement) resolveReadTargets(ctx context.Context, scope wireScope,
	request statusevidence.ReadRequest) ([]TargetSelection, error) {
	if !request.InitialWorkloadPlacement || scope.AssignmentGeneration != 1 ||
		scope.ProtectedTargetsDigest != p.policy.targetsDigest {
		return nil, errUnresolvedTarget
	}
	seen := make(map[string]struct{}, len(request.Items))
	targets := make([]TargetSelection, 0, len(request.Items))
	for _, item := range request.Items {
		if _, duplicate := seen[item.ID]; duplicate || item.Kind != statusevidence.KindInstances || ctx.Err() != nil {
			return nil, errUnresolvedTarget
		}
		if _, err := selectorFor(item, request.Scope.SpecRevision); err != nil {
			return nil, err
		}
		seen[item.ID] = struct{}{}
		targets = append(targets, TargetSelection{ItemID: item.ID, Target: p.policy.workloadTarget})
	}
	return targets, nil
}

func marshalPlacementItem(selector wireItem) ([]byte, string, error) {
	item := placementItem{ItemID: selector.ItemID, Kind: selector.Kind, Selector: selector.Selector}
	raw, err := json.Marshal(item)
	if err != nil {
		return nil, "", err
	}
	item.SelectorDigest, err = jcsDigest(raw)
	if err != nil {
		return nil, "", err
	}
	result, err := json.Marshal(item)
	return result, item.SelectorDigest, err
}

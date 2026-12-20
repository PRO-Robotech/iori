// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package effectreadback reads scoped evidence from trusted effect owners.
package effectreadback

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sync/semaphore"

	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

const maxBatchItems = 256

var errUnresolvedTarget = errors.New("effect evidence target is unresolved")

type TargetBinding struct {
	Target  store.FenceTarget
	OwnerID string
}

type TargetSelection struct {
	ItemID         string
	Target         store.FenceTarget
	CoverageDigest string // Required only for a retired workload's complete slot inventory.
}

// TargetResolver reads the authoritative placement of each exact selector.
// The protected set can contain several owners of the same class, including
// predecessors. The resolver is bound to this installation and must verify
// the address, generation, revision and inventory digest of the placement.
type TargetResolver interface {
	ResolveReadTargets(context.Context, statusevidence.ReadRequest) ([]TargetSelection, error)
}

type Config struct {
	InstallationID   string
	Owners           []OwnerConfig
	Targets          []TargetBinding
	Timeout          time.Duration
	ParallelOwners   int
	NativeJobOutcome *NativeJobOutcomeConfig

	// RetirementTargets optionally overrides the owner for retirement evidence
	// on an existing workload or route target.
	RetirementTargets []TargetBinding
}

type Client struct {
	installation     string
	owners           map[store.FenceTarget]*ownerConnection
	retirementOwners map[store.FenceTarget]*ownerConnection
	resolver         TargetResolver
	timeout          time.Duration
	parallel         int
	limit            *semaphore.Weighted
	nativeJobOutcome *NativeJobOutcomeConfig
}

var _ statusevidence.Authority = (*Client)(nil)

func New(config Config, resolver TargetResolver) (*Client, error) {
	if config.Timeout == 0 {
		config.Timeout = 2 * time.Second
	}
	if config.ParallelOwners == 0 {
		config.ParallelOwners = 8
	}
	if !wireIDPattern.MatchString(config.InstallationID) || resolver == nil || (len(config.Targets) == 0 && config.NativeJobOutcome == nil) ||
		config.Timeout < 0 || config.Timeout > 3*time.Second || config.ParallelOwners < 1 || config.ParallelOwners > 64 {
		return nil, errors.New("invalid effect owner installation configuration")
	}
	connections := make(map[string]*ownerConnection, len(config.Owners))
	peers := make(map[string]struct{}, len(config.Owners))
	for _, owner := range config.Owners {
		_, repeated := peers[owner.PeerURI]
		if !wireIDPattern.MatchString(owner.ID) || connections[owner.ID] != nil || repeated {
			return nil, errors.New("duplicate or invalid effect owner identity")
		}
		connection, err := newOwnerConnection(owner, config.Timeout)
		if err != nil {
			return nil, err
		}
		connections[owner.ID] = connection
		peers[owner.PeerURI] = struct{}{}
	}
	owners := make(map[store.FenceTarget]*ownerConnection, len(config.Targets))
	for _, binding := range config.Targets {
		connection := connections[binding.OwnerID]
		if connection == nil || owners[binding.Target] != nil || !referencePattern.MatchString(binding.Target.TargetID) ||
			!slices.Contains([]string{"workloads", "routes", "jobs"}, binding.Target.Kind) {
			return nil, errors.New("invalid or duplicate effect target binding")
		}
		owners[binding.Target] = connection
	}
	var nativeJobOutcome *NativeJobOutcomeConfig
	if config.NativeJobOutcome != nil {
		if config.InstallationID != "iori-mvp" || !config.NativeJobOutcome.valid() || owners[nativeJobOutcomeTarget] != nil {
			return nil, errOwnerConfig
		}
		native := *config.NativeJobOutcome
		nativeJobOutcome = &native
		owners[nativeJobOutcomeTarget] = &ownerConnection{nativeJobOutcome: nativeJobOutcome}
	}
	retirementOwners := make(map[store.FenceTarget]*ownerConnection, len(config.RetirementTargets))
	for _, binding := range config.RetirementTargets {
		connection := connections[binding.OwnerID]
		if !slices.Contains([]string{"workloads", "routes"}, binding.Target.Kind) || connection == nil ||
			owners[binding.Target] == nil || retirementOwners[binding.Target] != nil {
			return nil, errors.New("invalid or duplicate effect retirement target binding")
		}
		retirementOwners[binding.Target] = connection
	}
	return &Client{installation: config.InstallationID, owners: owners, retirementOwners: retirementOwners, resolver: resolver, timeout: config.Timeout,
		parallel: config.ParallelOwners, limit: semaphore.NewWeighted(int64(config.ParallelOwners)), nativeJobOutcome: nativeJobOutcome}, nil
}

func (c *Client) Close() {
	if c != nil && c.nativeJobOutcome != nil {
		c.nativeJobOutcome.Reader.Close()
	}
}

func (c *Client) ReadStatusEvidence(ctx context.Context, request statusevidence.ReadRequest) (statusevidence.ReadResult, error) {
	if c == nil || c.resolver == nil {
		return statusevidence.ReadResult{}, errUnresolvedTarget
	}
	call, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	groups, scope, err := c.place(call, request)
	if err != nil {
		return statusevidence.ReadResult{}, err
	}
	result := statusevidence.ReadResult{Scope: request.Scope, Items: make([]statusevidence.ReadEvidence, len(request.Items))}
	parallel, ctx := errgroup.WithContext(call)
	parallel.SetLimit(c.parallel)
	for owner, group := range groups {
		parallel.Go(func() error {
			if err := c.limit.Acquire(ctx, 1); err != nil {
				return errOwnerUnavailable
			}
			defer c.limit.Release(1)
			if owner.nativeJobOutcome != nil {
				return owner.nativeJobOutcome.read(ctx, scope, group, result.Items)
			}
			if err := readGroup(ctx, owner, scope, group, result.Items); err != nil {
				return err
			}
			if request.Historical {
				return nil
			}
			return corroborateWorkloadProfiles(ctx, owner, scope, group, result.Items)
		})
	}
	if err := parallel.Wait(); err != nil {
		return statusevidence.ReadResult{}, err
	}
	if call.Err() != nil {
		return statusevidence.ReadResult{}, errOwnerUnavailable
	}
	return result, nil
}

type placedItem struct {
	input            statusevidence.ReadItem
	wire             wireItem
	index            int
	coverageDigest   string
	protectedTargets []store.FenceTarget
}

func (c *Client) place(ctx context.Context, request statusevidence.ReadRequest) (map[*ownerConnection][]placedItem, wireScope, error) {
	scope, err := newWireScope(c.installation, request.Scope)
	if err != nil || len(request.Items) > maxBatchItems {
		return nil, wireScope{}, errMalformedEvidence
	}
	targets, hash, ok := store.CanonicalFenceTargets(request.ProtectedTargets)
	if !ok || hash != request.Scope.ProtectedTargetsDigest {
		return nil, wireScope{}, errUnresolvedTarget
	}
	wireItems := make([]wireItem, len(request.Items))
	indices := make(map[string]int, len(request.Items))
	for i, item := range request.Items {
		if _, duplicate := indices[item.ID]; duplicate {
			return nil, wireScope{}, errMalformedEvidence
		}
		wireItems[i], err = selectorFor(item, request.Scope.SpecRevision)
		if err != nil {
			return nil, wireScope{}, err
		}
		indices[item.ID] = i
	}
	groups := make(map[*ownerConnection][]placedItem)
	if len(wireItems) == 0 {
		return groups, scope, nil
	}
	// The resolver sees the same immutable inputs the transport validates.
	selectionRequest := request
	selectionRequest.ProtectedTargets = slices.Clone(targets)
	selectionRequest.Items = slices.Clone(request.Items)
	for i := range selectionRequest.Items {
		selectionRequest.Items[i].InstanceIDs = slices.Clone(request.Items[i].InstanceIDs)
	}
	selections, err := c.resolver.ResolveReadTargets(ctx, selectionRequest)
	if err != nil || ctx.Err() != nil || len(selections) != len(wireItems) {
		return nil, wireScope{}, errUnresolvedTarget
	}
	for _, selection := range selections {
		i, known := indices[selection.ItemID]
		owner := c.owners[selection.Target]
		if !known || owner == nil || selection.Target.Kind != targetClass(wireItems[i].Kind) {
			return nil, wireScope{}, errUnresolvedTarget
		}
		if _, found := slices.BinarySearchFunc(targets, selection.Target, store.CompareFenceTargets); !found {
			return nil, wireScope{}, errUnresolvedTarget
		}
		kind := wireItems[i].Kind
		if kind == statusevidence.KindRetiredWorkload {
			if !wireDigestPattern.MatchString(selection.CoverageDigest) {
				return nil, wireScope{}, errUnresolvedTarget
			}
		} else if selection.CoverageDigest != "" {
			return nil, wireScope{}, errUnresolvedTarget
		}
		if kind == statusevidence.KindRetiredWorkload || kind == statusevidence.KindRetiredRoute {
			if override := c.retirementOwners[selection.Target]; override != nil {
				owner = override
			}
		}
		delete(indices, selection.ItemID)
		wireItems[i].Target = selection.Target
		groups[owner] = append(groups[owner], placedItem{
			input: request.Items[i], wire: wireItems[i], index: i,
			coverageDigest: selection.CoverageDigest, protectedTargets: targets,
		})
	}
	return groups, scope, nil
}

func readGroup(ctx context.Context, owner *ownerConnection, scope wireScope, items []placedItem, results []statusevidence.ReadEvidence) error {
	wireItems := make([]wireItem, len(items))
	for i, item := range items {
		wireItems[i] = item.wire
	}
	packet, response, err := readOwnerItems(ctx, owner, scope, wireItems)
	if err == nil {
		return applyResponse(response, packet, items, results)
	}
	if !errors.Is(err, errOwnerResponseLimit) {
		return err
	}
	if len(items) < 2 {
		return errOwnerUnavailable
	}
	middle := len(items) / 2
	if err := readGroup(ctx, owner, scope, items[:middle], results); err != nil {
		return err
	}
	return readGroup(ctx, owner, scope, items[middle:], results)
}

func readOwnerItems(ctx context.Context, owner *ownerConnection, scope wireScope, items []wireItem) (wireRequest, []byte, error) {
	if ctx.Err() != nil {
		return wireRequest{}, nil, errOwnerUnavailable
	}
	packet := wireRequest{Version: 1, RequestID: uuid.NewString(), Scope: scope, Items: items}
	request, err := json.Marshal(packet)
	if err != nil {
		return wireRequest{}, nil, errMalformedEvidence
	}
	if len(request) > maxOwnerBodyBytes {
		return wireRequest{}, nil, errOwnerResponseLimit
	}
	response, err := owner.read(ctx, request)
	return packet, response, err
}

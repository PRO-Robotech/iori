// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"context"
	"sync"
	"time"
)

// NewKindCNPGPostgresObserver opts the installed Kind owner into transport
// address recovery. Genesis and production use the fixed-address constructors.
func NewKindCNPGPostgresObserver(ctx context.Context, peers map[PeerIdentity]PostgresPeerConfig, maxReplyAge time.Duration,
	enrolled CNPGTopology, placement KindCNPGPlacement, reader KindCNPGTopologyReader,
) (*PostgresObserver, error) {
	if !placement.Valid() || !enrolled.Valid() || reader == nil ||
		enrolled.Primary.PodName != enrolled.ClusterName+"-1" || enrolled.Standby.PodName != enrolled.ClusterName+"-2" {
		return nil, errInvalidConfig
	}
	configs := make(map[PeerIdentity]PostgresPeerConfig, len(peers))
	for id, peer := range peers {
		if !peer.valid() {
			return nil, errInvalidConfig
		}
		// TLS must authenticate the CNPG Service name across address changes.
		host := peer.Database.ConnConfig.Host
		if host == enrolled.Primary.PodIP.String() || host == enrolled.Standby.PodIP.String() {
			return nil, errInvalidConfig
		}
		peer.Database = peer.Database.Copy()
		peer.Database.ConnConfig.TLSConfig = peer.Database.ConnConfig.TLSConfig.Clone()
		peer.Database.ConnConfig.TLSConfig.RootCAs = peer.Database.ConnConfig.TLSConfig.RootCAs.Clone()
		configs[id] = peer
	}
	observer, err := NewCNPGPostgresObserverForProfile(ctx, configs, maxReplyAge, enrolled, reader, ProfileKindSingleNode)
	if err != nil {
		return nil, err
	}
	observer.refresh = &kindAddressRefresh{placement: placement, reader: reader, peers: configs, maxReplyAge: maxReplyAge}
	return observer, nil
}

func (o *PostgresObserver) allowsKindAddressRefresh() bool {
	return o != nil && o.profile == ProfileKindSingleNode && o.cnpg != nil && o.refresh != nil
}

func (o *PostgresObserver) observeKindAddress(ctx context.Context, a Admission, published string) ([]StreamObservation, error) {
	if !o.allowsKindAddressRefresh() || !a.validGrantFor(ProfileKindSingleNode) ||
		!validKindAddressChange(published, a.Primary.ServerAddress) || ctx.Err() != nil {
		return nil, errPostgresUnproven
	}
	return o.refresh.observe(ctx, a, o.cnpg.topology, published, false)
}

type kindAddressRefresh struct {
	reader      KindCNPGTopologyReader
	placement   KindCNPGPlacement
	peers       map[PeerIdentity]PostgresPeerConfig
	maxReplyAge time.Duration

	mu        sync.Mutex
	current   *kindBoundPools
	closed    bool
	allocated int
	pools     sync.WaitGroup
}

// A live pair plus up to three draining generations. Reject further churn
// until one is fully closed rather than accumulating pools or goroutines.
const maxKindPoolPairs = 4

type kindBoundPools struct {
	observer *PostgresObserver
	users    int
}

func (k *kindAddressRefresh) observe(ctx context.Context, a Admission, enrolled CNPGTopology, published string,
	discoverAddress bool,
) ([]StreamObservation, error) {
	live, recheck, err := k.resolve(ctx, &a, enrolled, published, discoverAddress)
	if err != nil {
		return nil, err
	}
	// Both TCP destinations come from Kubernetes. The caller's SQL address
	// only checks the selected primary during a live verification.
	bound, err := k.acquire(ctx, live)
	if err != nil {
		return nil, errPostgresUnproven
	}
	defer k.release(bound)
	return bound.observer.sampleStreams(ctx, a, recheck)
}

func (k *kindAddressRefresh) resolve(ctx context.Context, a *Admission, enrolled CNPGTopology, published string,
	discoverAddress bool,
) (CNPGTopology, func() bool, error) {
	live, before, err := k.reader.ResolveKindCNPGTopology(ctx, enrolled, k.placement)
	if err != nil || !before.complete() || !live.sameEnrollment(enrolled) || ctx.Err() != nil {
		return CNPGTopology{}, nil, errPostgresUnproven
	}
	if discoverAddress {
		a.Primary.ServerAddress = live.Primary.PodIP.String()
	}
	if !live.matchesGrant(*a) || (live == enrolled && a.Primary.ServerAddress == published) {
		return CNPGTopology{}, nil, errPostgresUnproven
	}
	return live, func() bool {
		latest, after, err := k.reader.ResolveKindCNPGTopology(ctx, enrolled, k.placement)
		return err == nil && latest == live && before == after && ctx.Err() == nil
	}, nil
}

func (t CNPGTopology) sameEnrollment(enrolled CNPGTopology) bool {
	if !t.Valid() {
		return false
	}
	enrolled.Primary.PodIP, enrolled.Standby.PodIP = t.Primary.PodIP, t.Standby.PodIP
	return t == enrolled
}

// Only the last validated pair of pools is reusable. Reusing a pool never
// reuses its Kubernetes proof. In-flight reads finish on their original pair
// and must still verify the same placement after the final SQL read.
func (k *kindAddressRefresh) acquire(ctx context.Context, live CNPGTopology) (*kindBoundPools, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.closed || ctx.Err() != nil {
		return nil, errPostgresUnproven
	}
	if k.current == nil || k.current.observer.cnpg.topology != live {
		if k.allocated >= maxKindPoolPairs {
			return nil, errPostgresUnproven
		}
		next, err := NewCNPGPostgresObserverForProfile(ctx, k.peers, k.maxReplyAge, live, k.reader, ProfileKindSingleNode)
		if err != nil {
			return nil, err
		}
		k.retire()
		k.allocated++
		k.pools.Add(1)
		k.current = &kindBoundPools{observer: next}
	}
	k.current.users++
	return k.current, nil
}

func (k *kindAddressRefresh) release(pair *kindBoundPools) {
	k.mu.Lock()
	pair.users--
	unused := pair != k.current && pair.users == 0
	k.mu.Unlock()
	if unused {
		go k.dispose(pair)
	}
}

// Called exactly once, either on retirement of an idle pair or by its last
// user. pgxpool.Close may wait for network cleanup beyond the WAL deadline.
func (k *kindAddressRefresh) dispose(pair *kindBoundPools) {
	defer k.pools.Done()
	pair.observer.Close()
	k.mu.Lock()
	k.allocated--
	k.mu.Unlock()
}

// Caller holds mu.
func (k *kindAddressRefresh) retire() {
	if k.current != nil && k.current.users == 0 {
		go k.dispose(k.current)
	}
	k.current = nil
}

func (k *kindAddressRefresh) close() {
	k.mu.Lock()
	k.closed = true
	k.retire()
	k.mu.Unlock()
	// No further acquisitions can add to pools after the shutdown barrier.
	k.pools.Wait()
}

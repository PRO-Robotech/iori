// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func testKindPlacement() KindCNPGPlacement {
	const prefix = "c8316fbd-cae3-4f1e-aeb9-ba8e4c656a1"
	return KindCNPGPlacement{
		NodeName: "iori-control-plane", NodeUID: prefix + "1",
		Primary: KindCNPGVolume{ClaimUID: prefix + "2", VolumeName: "pvc-" + prefix + "2", VolumeUID: prefix + "3"},
		Standby: KindCNPGVolume{ClaimUID: prefix + "4", VolumeName: "pvc-" + prefix + "4", VolumeUID: prefix + "5"},
	}
}

func TestKindCNPGPlacementPins(t *testing.T) {
	placement := testKindPlacement()
	if !placement.Valid() {
		t.Fatal("valid node and storage pins rejected")
	}
	for _, change := range []func(*KindCNPGPlacement){
		func(p *KindCNPGPlacement) { p.NodeName = "node/name" },
		func(p *KindCNPGPlacement) { p.NodeUID = "" },
		func(p *KindCNPGPlacement) { p.Primary.VolumeUID = p.NodeUID },
		func(p *KindCNPGPlacement) { p.Primary.VolumeName = p.Standby.VolumeName },
		func(p *KindCNPGPlacement) { p.Primary.VolumeUID = p.Standby.ClaimUID },
		func(p *KindCNPGPlacement) { p.Standby = p.Primary },
		func(p *KindCNPGPlacement) { p.Standby.VolumeUID = "00000000-0000-0000-0000-000000000000" },
	} {
		changed := placement
		change(&changed)
		if changed.Valid() {
			t.Errorf("accepted invalid placement: %+v", changed)
		}
	}
}

type testKindResolver struct {
	t             *testing.T
	live          CNPGTopology
	versions      KindCNPGObservation
	err           error
	reads         int
	ordinaryReads int
}

func newTestKindResolver(t *testing.T) *testKindResolver {
	topology := testCNPGTopology()
	topology.Primary.PodIP = netip.MustParseAddr("10.244.0.33")
	topology.Standby.PodIP = netip.MustParseAddr("10.244.0.29")
	return &testKindResolver{t: t, live: topology, versions: KindCNPGObservation{
		CNPGTopologyObservation: CNPGTopologyObservation{ClusterVersion: "c", PrimaryVersion: "p", StandbyVersion: "s"},
		NodeVersion:             "n", PrimaryClaimVersion: "pc", PrimaryVolumeVersion: "pv", StandbyClaimVersion: "sc", StandbyVolumeVersion: "sv",
	}}
}
func (r *testKindResolver) ObserveCNPGTopology(context.Context, CNPGTopology) (CNPGTopologyObservation, error) {
	r.ordinaryReads++
	return CNPGTopologyObservation{}, ErrCNPGAddressChanged
}
func (r *testKindResolver) ResolveKindCNPGTopology(_ context.Context, enrolled CNPGTopology, placement KindCNPGPlacement) (CNPGTopology, KindCNPGObservation, error) {
	r.reads++
	if enrolled != testCNPGTopology() || placement != testKindPlacement() {
		r.t.Fatalf("caller changed enrollment or placement")
	}
	return r.live, r.versions, r.err
}

func testKindRuntime(t *testing.T, r *testKindResolver) (*PostgresObserver, Admission) {
	t.Helper()
	topology := testCNPGTopology()
	ca := newAuthorityTestCA(t)
	cert := ca.issue(t, x509.ExtKeyUsageServerAuth, topology.readWriteService())
	fingerprint := sha256.Sum256(cert.Certificate[0])
	pg := func(host string) *pgxpool.Config {
		c, err := pgxpool.ParseConfig("host=" + host + " port=5432 dbname=postgres user=wal_reader sslmode=require")
		if err != nil {
			t.Fatal(err)
		}
		c.ConnConfig.TLSConfig = &tls.Config{ServerName: host, RootCAs: ca.roots, MinVersion: tls.VersionTLS12}
		return c
	}
	peers := map[PeerIdentity]PostgresPeerConfig{
		topology.Primary.PeerIdentity: {Database: pg(topology.readWriteService()), CertificateSHA256: fingerprint},
		topology.Standby.PeerIdentity: {Database: pg(topology.ClusterName + "-ro"), CertificateSHA256: fingerprint,
			ReplicationClient: ReplicationClient{Role: "streaming_replica", IssuerDN: "/CN=test", SubjectDN: "/CN=streaming_replica", Serial: "42"}},
	}
	observer, err := NewKindCNPGPostgresObserver(t.Context(), peers, time.Second, topology, testKindPlacement(), r)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(observer.Close)
	a := kindAddressRefreshTestAdmission()
	a.PrimaryPeerIdentity = topology.Primary.PeerIdentity
	a.Primary.ServerAddress = r.live.Primary.PodIP.String()
	a.Primary.SynchronousStandbyNames = `ANY 1 ("iori-control-postgres-2")`
	a.Standby.PeerIdentity = topology.Standby.PeerIdentity
	a.Standby.ApplicationName = topology.Standby.PodName
	a.Standby.Channel = "_cnpg_iori_control_postgres_2"
	if !observer.allowsKindAddressRefresh() || !a.validGrantFor(ProfileKindSingleNode) || !r.live.matchesGrant(a) {
		t.Fatal("invalid test grant or observer")
	}
	return observer, a
}

func TestKindCNPGRecheckBindsBothSidesOfSQLSample(t *testing.T) {
	for name, change := range map[string]func(*testKindResolver){
		"unchanged":           nil,
		"cluster":             func(r *testKindResolver) { r.versions.ClusterVersion += "2" },
		"primary":             func(r *testKindResolver) { r.versions.PrimaryVersion += "2" },
		"standby":             func(r *testKindResolver) { r.versions.StandbyVersion += "2" },
		"node":                func(r *testKindResolver) { r.versions.NodeVersion += "2" },
		"primary claim":       func(r *testKindResolver) { r.versions.PrimaryClaimVersion += "2" },
		"primary volume":      func(r *testKindResolver) { r.versions.PrimaryVolumeVersion += "2" },
		"standby claim":       func(r *testKindResolver) { r.versions.StandbyClaimVersion += "2" },
		"standby volume":      func(r *testKindResolver) { r.versions.StandbyVolumeVersion += "2" },
		"new primary address": func(r *testKindResolver) { r.live.Primary.PodIP = netip.MustParseAddr("10.244.0.50") },
		"different standby":   func(r *testKindResolver) { r.live.Standby.PodUID = r.live.Primary.PodUID },
		"read failure":        func(r *testKindResolver) { r.err = context.DeadlineExceeded },
	} {
		t.Run(name, func(t *testing.T) {
			resolver := newTestKindResolver(t)
			owner, grant := testKindRuntime(t, resolver)
			got, check, err := owner.refresh.resolve(t.Context(), &grant, testCNPGTopology(), grant.Primary.ServerAddress, false)
			if err != nil || got != resolver.live || check == nil {
				t.Fatalf("missing initial binding: %v", err)
			}
			if change != nil {
				change(resolver)
			}
			if check() != (change == nil) || resolver.reads != 2 {
				t.Fatal("accepted changed evidence or skipped recheck")
			}
		})
	}
}

func TestKindCNPGReadinessDiscoversOnlyTheEnrolledServingPrimary(t *testing.T) {
	r := newTestKindResolver(t)
	o, grant := testKindRuntime(t, r)
	enrolled := testCNPGTopology()
	published := enrolled.Primary.PodIP.String()
	grant.Primary.ServerAddress = published
	live, check, err := o.refresh.resolve(t.Context(), &grant, enrolled, published, true)
	if err != nil || live != r.live || grant.Primary.ServerAddress != r.live.Primary.PodIP.String() || r.reads != 1 {
		t.Fatalf("readiness failed to discover enrolled primary: %s, %v", grant.Primary.ServerAddress, err)
	}
	if !check() || r.reads != 2 {
		t.Fatal("readiness did not recheck the discovered placement")
	}
	r.live.Primary.PodName = "replacement"
	grant.Primary.ServerAddress = published
	if _, _, err := o.refresh.resolve(t.Context(), &grant, enrolled, published, true); !errors.Is(err, errPostgresUnproven) {
		t.Fatalf("readiness accepted an unenrolled primary: %v", err)
	}
}

func TestKindCNPGRejectsUnprovenTargetBeforeOpeningPools(t *testing.T) {
	for name, change := range map[string]func(*testKindResolver, *Admission){
		"stale SQL address": func(_ *testKindResolver, a *Admission) {
			a.Primary.ServerAddress = testCNPGTopology().Primary.PodIP.String()
		},
		"caller address":                 func(_ *testKindResolver, a *Admission) { a.Primary.ServerAddress = "10.244.1.42" },
		"other cluster":                  func(r *testKindResolver, _ *Admission) { r.live.ClusterUID = testKindPlacement().NodeUID },
		"unenrolled standby":             func(r *testKindResolver, _ *Admission) { r.live.Standby.PodName = "replacement" },
		"reused primary IP":              func(r *testKindResolver, _ *Admission) { r.live.Standby.PodIP = r.live.Primary.PodIP },
		"changed volume missing version": func(r *testKindResolver, _ *Admission) { r.versions.PrimaryVolumeVersion = "" },
		"unchanged pair after reported address change": func(r *testKindResolver, a *Admission) {
			r.live = testCNPGTopology()
			a.Primary.ServerAddress = r.live.Primary.PodIP.String()
		},
		"failed resolution": func(r *testKindResolver, _ *Admission) { r.err = context.DeadlineExceeded },
	} {
		t.Run(name, func(t *testing.T) {
			resolver := newTestKindResolver(t)
			o, a := testKindRuntime(t, resolver)
			change(resolver, &a)
			samples, err := o.ObserveStreams(t.Context(), a)
			if !errors.Is(err, errPostgresUnproven) || samples != nil || o.refresh.current != nil || resolver.reads != 1 {
				t.Fatalf("unexpected proof, pool or read count: %v, %v, %d", samples, err, resolver.reads)
			}
		})
	}
}

func TestKindCNPGFailedReadDoesNotStartPlacement(t *testing.T) {
	for name, failure := range map[string]error{
		"missing versions": nil,
		"unproven":         errPostgresUnproven,
		"deadline":         context.DeadlineExceeded,
		"unavailable":      errors.New("transport unavailable"),
	} {
		t.Run(name, func(t *testing.T) {
			resolver := newTestKindResolver(t)
			o, grant := testKindRuntime(t, resolver)
			grant.Primary.ServerAddress = testCNPGTopology().Primary.PodIP.String()
			reads := 0
			o.cnpg.reader = cnpgTopologyReaderFunc(func(context.Context, CNPGTopology) (CNPGTopologyObservation, error) {
				reads++
				return CNPGTopologyObservation{}, failure
			})
			samples, err := o.ObserveStreams(t.Context(), grant)
			if !errors.Is(err, errPostgresUnproven) || samples != nil || o.refresh.current != nil || reads != 1 || resolver.reads != 0 {
				t.Fatalf("ordinary failure started another proof: err=%v, reads=%d, placement=%d", err, reads, resolver.reads)
			}
		})
	}
}

func TestKindCNPGStandbyMoveRequiresPlacementBeforeSQL(t *testing.T) {
	resolver := newTestKindResolver(t)
	o, grant := testKindRuntime(t, resolver)
	resolver.live.Primary.PodIP = testCNPGTopology().Primary.PodIP
	grant.Primary.ServerAddress = resolver.live.Primary.PodIP.String()
	// Only the standby moved. Missing storage evidence stops the fresh proof.
	resolver.versions.StandbyVolumeVersion = ""
	samples, err := o.ObserveStreams(t.Context(), grant)
	if !errors.Is(err, errPostgresUnproven) || samples != nil || o.refresh.current != nil || resolver.ordinaryReads != 1 || resolver.reads != 1 {
		t.Fatalf("incomplete movement proof: err=%v, reads=%d, placement=%d", err, resolver.ordinaryReads, resolver.reads)
	}
}

func TestKindCNPGRebindPoolsPreserveTLSAndRetire(t *testing.T) {
	r := newTestKindResolver(t)
	o, a := testKindRuntime(t, r)
	live, check, err := o.refresh.resolve(t.Context(), &a, testCNPGTopology(), a.Primary.ServerAddress, false)
	if err != nil {
		t.Fatal(err)
	}
	first, err := o.refresh.acquire(t.Context(), live)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if first != nil {
			o.refresh.release(first)
		}
	}()
	if first.observer.allowsKindAddressRefresh() {
		t.Fatal("alternate pools must stay pinned to one pair")
	}
	for _, peer := range []CNPGInstance{live.Primary, live.Standby} {
		cfg := first.observer.peers[peer.PeerIdentity].pool.Config().ConnConfig
		ips, err := cfg.LookupFunc(t.Context(), cfg.Host)
		if err != nil || !slices.Equal(ips, []string{peer.PodIP.String()}) || cfg.TLSConfig.ServerName != cfg.Host || cfg.TLSConfig.InsecureSkipVerify || cfg.TLSConfig.VerifyConnection == nil {
			t.Fatalf("peer %s did not keep its independent SQL address and TLS pin", peer.PodName)
		}
		if _, err := cfg.DialFunc(t.Context(), "tcp", "10.244.0.115:5432"); !errors.Is(err, errPostgresUnproven) {
			t.Fatal("accepted an unrelated dial destination")
		}
	}
	if !check() {
		t.Fatal("stable pair rejected")
	}
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			topo := live
			topo.Standby.PodIP = netip.MustParseAddr("10.244.0.82")
			pair, err := o.refresh.acquire(t.Context(), topo)
			if err != nil {
				t.Error(err)
				return
			}
			defer o.refresh.release(pair)
			if pair.observer.cnpg.topology != topo {
				t.Error("reused pool for wrong addresses")
			}
		})
	}
	wg.Wait()
	o.refresh.release(first)
	first = nil
	o.Close()
	if _, err = o.refresh.acquire(t.Context(), live); err == nil || o.refresh.current != nil {
		t.Fatal("reopened retired pools after shutdown")
	}
}

func TestWALKindReturnToEnrolledIPUsesFullPlacementProof(t *testing.T) {
	for _, phase := range []string{openPhase, confirmPhase} {
		t.Run(phase, func(t *testing.T) {
			r := newTestKindResolver(t)
			o, admitted := testKindRuntime(t, r)
			r.live = testCNPGTopology()
			current := admitted
			current.Primary.ServerAddress = r.live.Primary.PodIP.String()
			if current == admitted {
				t.Fatal("test needs a published IP different from the installed one")
			}
			live, check, err := o.refresh.resolve(t.Context(), &current, r.live, admitted.Primary.ServerAddress, false)
			if err != nil || live != r.live || !check() {
				t.Fatalf("stable enrollment with a changed published address: %v", err)
			}
			r.versions.PrimaryClaimVersion = ""
			if check() {
				t.Fatal("accepted missing storage version after SQL")
			}
			r.reads = 0
			owner := newAddressRefreshTestOwner(t, admitted, o)
			packet := testOwnerPacket(phase)
			packet.Primary = wirePrimary(current.Primary)
			if phase == confirmPhase {
				packet.StandbyChannel = admitted.Standby.Channel
			}
			if _, ok := owner.verify(t.Context(), packet); ok || r.ordinaryReads != 0 || r.reads != 1 || o.refresh.current != nil {
				t.Fatalf("invalid return to enrolled IP, approved=%v ordinary=%d placement=%d", ok, r.ordinaryReads, r.reads)
			}
		})
	}
}

func TestKindCNPGRebindLimitsDrainingPoolsAndWaitsOnShutdown(t *testing.T) {
	r := newTestKindResolver(t)
	o, _ := testKindRuntime(t, r)
	k := o.refresh
	var held []*kindBoundPools
	defer func() {
		for _, pair := range held {
			k.release(pair)
		}
	}()
	live := r.live
	for range maxKindPoolPairs {
		pair, err := k.acquire(t.Context(), live)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, pair)
		live.Standby.PodIP = live.Standby.PodIP.Next()
		if live.Standby.PodIP == live.Primary.PodIP {
			live.Standby.PodIP = live.Standby.PodIP.Next()
		}
	}
	if pair, err := k.acquire(t.Context(), live); !errors.Is(err, errPostgresUnproven) {
		if pair != nil {
			k.release(pair)
		}
		t.Fatal("unbounded new pool while all old pairs are in use")
	}
	// The bound must never prevent using the currently validated pair.
	pair, err := k.acquire(t.Context(), held[len(held)-1].observer.cnpg.topology)
	if err != nil {
		t.Fatal(err)
	}
	k.release(pair)
	done := make(chan struct{})
	go func() {
		o.Close()
		close(done)
	}()
	deadline := time.After(3 * time.Second)
	for {
		k.mu.Lock()
		closed := k.closed
		k.mu.Unlock()
		if closed {
			break
		}
		select {
		case <-deadline:
			t.Fatal("shutdown did not close the acquisition gate")
		case <-time.After(time.Millisecond):
		}
	}
	select {
	case <-done:
		t.Fatal("shutdown ignored in-flight leases")
	default:
	}
	for _, pair := range held {
		k.release(pair)
	}
	held = nil
	select {
	case <-done:
		if k.allocated != 0 {
			t.Fatalf("%d pools still draining", k.allocated)
		}
	case <-deadline:
		t.Fatal("shutdown did not reclaim all pools")
	}
}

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
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func testCNPGTopology() CNPGTopology {
	const primaryUID = "66215ba7-6e1b-4e8f-82b6-a032bd00935d"
	const standbyUID = "66215ba7-6e1b-4e8f-82b6-a032bd00935e"
	return CNPGTopology{
		Namespace:   "prt-iori",
		ClusterName: "iori-control-postgres",
		ClusterUID:  "66215ba7-6e1b-4e8f-82b6-a032bd00935c",
		Primary: CNPGInstance{
			PeerIdentity: "cnpg-" + primaryUID, PodName: "iori-control-postgres-1", PodUID: primaryUID,
			PodIP: netip.MustParseAddr("10.244.0.10"),
		},
		Standby: CNPGInstance{
			PeerIdentity: "cnpg-" + standbyUID, PodName: "iori-control-postgres-2", PodUID: standbyUID,
			PodIP: netip.MustParseAddr("10.244.0.11"),
		},
	}
}

type cnpgTopologyReaderFunc func(context.Context, CNPGTopology) (CNPGTopologyObservation, error)

func (f cnpgTopologyReaderFunc) ObserveCNPGTopology(ctx context.Context, t CNPGTopology) (CNPGTopologyObservation, error) {
	return f(ctx, t)
}

func TestCNPGSharedSQLCertificateRequiresExactEnrollment(t *testing.T) {
	topology := testCNPGTopology()
	ca := newAuthorityTestCA(t)
	certificate := ca.issue(t, x509.ExtKeyUsageServerAuth, topology.Primary.PodIP.String())
	fingerprint := sha256.Sum256(certificate.Certificate[0])
	poolConfig := func(host string) *pgxpool.Config {
		t.Helper()
		config, err := pgxpool.ParseConfig("host=" + host + " port=5432 user=wal_reader dbname=postgres sslmode=require")
		if err != nil {
			t.Fatal(err)
		}
		config.ConnConfig.TLSConfig = &tls.Config{ServerName: host, RootCAs: ca.roots}
		return config
	}
	peers := map[PeerIdentity]PostgresPeerConfig{
		topology.Primary.PeerIdentity: {
			Database: poolConfig("iori-control-postgres-rw.prt-iori.svc.cluster.local"), CertificateSHA256: fingerprint,
		},
		topology.Standby.PeerIdentity: {
			Database: poolConfig("iori-control-postgres-ro.prt-iori.svc"), CertificateSHA256: fingerprint,
			ReplicationClient: ReplicationClient{Role: "streaming_replica", IssuerDN: "/CN=pg-test-ca", SubjectDN: "/CN=streaming_replica", Serial: "42"},
		},
	}
	if observer, err := NewPostgresObserver(t.Context(), peers, time.Second); observer != nil || !errors.Is(err, errInvalidConfig) {
		t.Fatalf("default observer accepted shared leaf: %v", err)
	}
	reader := cnpgTopologyReaderFunc(func(context.Context, CNPGTopology) (CNPGTopologyObservation, error) {
		return CNPGTopologyObservation{}, errors.New("unexpected topology read")
	})
	observer, err := NewCNPGPostgresObserver(t.Context(), peers, time.Second, topology, reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(observer.Close)
	for _, test := range []struct {
		name   string
		change func(*CNPGTopology)
	}{
		{"same address", func(p *CNPGTopology) { p.Standby.PodIP = p.Primary.PodIP }},
		{"same name", func(p *CNPGTopology) { p.Standby.PodName = p.Primary.PodName }},
		{"same UID", func(p *CNPGTopology) {
			p.Standby.PodUID, p.Standby.PeerIdentity = p.Primary.PodUID, p.Primary.PeerIdentity
		}},
		{"new Pod with old peer identity", func(p *CNPGTopology) { p.Standby.PodUID = "66215ba7-6e1b-4e8f-82b6-a032bd00935f" }},
		{"wrong namespace", func(p *CNPGTopology) { p.Namespace = "other" }},
		{"loopback address", func(p *CNPGTopology) { p.Standby.PodIP = netip.MustParseAddr("127.0.0.1") }},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate := topology
			test.change(&candidate)
			if observer, err := NewCNPGPostgresObserver(t.Context(), peers, time.Second, candidate, reader); observer != nil || !errors.Is(err, errInvalidConfig) {
				t.Fatalf("accepted invalid enrollment: %v", err)
			}
		})
	}
	if observer, err := NewCNPGPostgresObserver(t.Context(), peers, time.Second, topology, nil); observer != nil || !errors.Is(err, errInvalidConfig) {
		t.Fatalf("accepted a shared leaf without Kubernetes evidence: %v", err)
	}

	t.Run("OpenBao replication pin", func(t *testing.T) {
		topology.ClusterName = "iori-postgres"
		primary := peers[topology.Primary.PeerIdentity]
		primary.Database = poolConfig("iori-postgres-rw.prt-iori.svc")
		peers[topology.Primary.PeerIdentity] = primary
		standby := peers[topology.Standby.PeerIdentity]
		standby.Database = poolConfig("iori-postgres-ro.prt-iori.svc")
		for _, tc := range []struct {
			name, subject, issuer, role string
			want                        bool
		}{
			{"external issuer with mapped subject", "/CN=external-replica", "/CN=database-admin-ca", "streaming_replica", true},
			{"external issuer missing subject", "", "/CN=database-admin-ca", "streaming_replica", false},
			{"cluster subject", "/CN=iori-postgres-replication", "/CN=Iori Kind iori-postgres CA", "streaming_replica", true},
			{"stock subject", "/CN=streaming_replica", "/CN=Iori Kind iori-postgres CA", "streaming_replica", false},
			{"foreign subject", "/CN=kaname-postgres-replication", "/CN=Iori Kind iori-postgres CA", "streaming_replica", false},
			{"foreign issuer", "/CN=iori-postgres-replication", "/CN=Iori Kind kaname-postgres CA", "streaming_replica", false},
			{"foreign role", "/CN=iori-postgres-replication", "/CN=Iori Kind iori-postgres CA", "iori-postgres-replication", false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				standby.ReplicationClient = ReplicationClient{Role: tc.role, SubjectDN: tc.subject, IssuerDN: tc.issuer, Serial: "42"}
				peers[topology.Standby.PeerIdentity] = standby
				observer, err := NewCNPGPostgresObserverForProfile(t.Context(), peers, time.Second, topology, reader, ProfileKindSingleNode)
				if (err == nil) != tc.want {
					t.Fatalf("observer accepted the pin = %t, want %t, error %v", err == nil, tc.want, err)
				}
				if tc.want {
					defer observer.Close()
					if got := observer.peers[topology.Standby.PeerIdentity].walClient; got != standby.ReplicationClient {
						t.Fatalf("observer stored replication pin %+v, want %+v", got, standby.ReplicationClient)
					}
				}
			})
		}
	})
}

func TestCNPGDialPinsIPWithUnchangedTLSHostname(t *testing.T) {
	topology := testCNPGTopology()
	for _, test := range []struct {
		host string
		want bool
	}{
		{"iori-control-postgres-ro", true},
		{"iori-control-postgres-ro.prt-iori.svc.cluster.local", true},
		{topology.Standby.PodIP.String(), true},
		{topology.Primary.PodIP.String(), false},
		{"iori-control-postgres-rw", false},
		{"iori-control-postgres-ro.other.svc", false},
		{"example.net", false},
	} {
		t.Run(test.host, func(t *testing.T) {
			config, err := pgxpool.ParseConfig("host=" + test.host + " port=5432 dbname=postgres sslmode=verify-full")
			if err != nil {
				t.Fatal(err)
			}
			if got := topology.configureDial(config, topology.Standby.PeerIdentity); got != test.want {
				t.Fatalf("configureDial returned %t, want %t", got, test.want)
			}
			if !test.want {
				return
			}
			conn := config.ConnConfig
			ip, err := conn.LookupFunc(t.Context(), test.host)
			if err != nil || !slices.Equal(ip, []string{topology.Standby.PodIP.String()}) || conn.TLSConfig.ServerName != test.host {
				t.Fatalf("lookup returned %v, %v and TLS name %q", ip, err, conn.TLSConfig.ServerName)
			}
			if ip, err := conn.LookupFunc(t.Context(), "other"); ip != nil || !errors.Is(err, errPostgresUnproven) {
				t.Fatalf("accepted other name: %v %v", ip, err)
			}
			if socket, err := conn.DialFunc(t.Context(), "tcp", topology.Primary.PodIP.String()+":5432"); socket != nil || !errors.Is(err, errPostgresUnproven) {
				t.Fatalf("accepted other dial destination: %v", err)
			}
		})
	}
}

func TestCNPGGrantAndSenderAreBoundToEnrolledInstances(t *testing.T) {
	topology := testCNPGTopology()
	grant := testAdmission()
	grant.PrimaryPeerIdentity = topology.Primary.PeerIdentity
	grant.Primary.ServerAddress = topology.Primary.PodIP.String()
	grant.Primary.SynchronousStandbyNames = `ANY 1 ("iori-control-postgres-2")`
	grant.Standby.PeerIdentity = topology.Standby.PeerIdentity
	grant.Standby.ApplicationName = topology.Standby.PodName
	grant.Standby.Channel = "_cnpg_iori_control_postgres_2"
	if !grant.validGrant() || !topology.matchesGrant(grant) {
		t.Fatal("rejected grant for the enrolled instances")
	}
	replaced := topology
	replaced.Standby.PodUID = "66215ba7-6e1b-4e8f-82b6-a032bd00935f"
	replaced.Standby.PeerIdentity = PeerIdentity("cnpg-" + replaced.Standby.PodUID)
	if !replaced.Valid() || replaced.matchesGrant(grant) {
		t.Fatal("old grant survived reenrollment of a Pod with the same name and IP")
	}
	for _, test := range []struct {
		name   string
		change func(*streamSample)
		want   bool
	}{
		{name: "live standby", change: func(*streamSample) {}, want: true},
		{name: "spurious sender client IP", change: func(sample *streamSample) { sample.clientAddress = "10.244.0.12" }},
		{name: "unset sender PID", change: func(sample *streamSample) { sample.pid = 0 }},
		{name: "unset backend start", change: func(sample *streamSample) { sample.backendStart = time.Time{} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			sample := streamSample{clientAddress: topology.Standby.PodIP.String(), pid: 42, backendStart: time.Now()}
			test.change(&sample)
			if got := topology.matchesSender(sample); got != test.want {
				t.Fatalf("matchesSender returned %t, want %t", got, test.want)
			}
		})
	}
}

func TestWALWireAcceptsNativeCNPGChannel(t *testing.T) {
	for _, test := range []struct {
		channel string
		valid   bool
	}{
		{"_cnpg_iori_control_postgres_2", true},
		{"_" + strings.Repeat("0", 62), true},
		{"_" + strings.Repeat("0", 63), false},
		{"_CNPG_WRONG_CASE", false},
		{"_cnpg/invalid", false},
		{"existing-Wal.channel_1", true},
	} {
		t.Run(test.channel, func(t *testing.T) {
			packet := testOwnerPacket(confirmPhase)
			packet.StandbyChannel = test.channel
			if _, valid := decodeWALRequest([]byte(testOwnerBody(t, packet))); valid != test.valid {
				t.Fatalf("confirm request valid = %t, want %t", valid, test.valid)
			}
			admission := testAdmission()
			admission.Standby.Channel = test.channel
			if valid := admission.validGrant(); valid != test.valid {
				t.Fatalf("grant valid = %t, want %t", valid, test.valid)
			}
		})
	}
}

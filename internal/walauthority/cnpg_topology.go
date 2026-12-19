// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// CNPGTopology enrolls two live, distinct instances of a single CNPG Cluster.
// A replacement Pod needs a new peer identity and a new admission generation.
type CNPGTopology struct {
	Namespace   string       `json:"namespace"`
	ClusterName string       `json:"clusterName"`
	ClusterUID  string       `json:"clusterUid"`
	Primary     CNPGInstance `json:"primary"`
	Standby     CNPGInstance `json:"standby"`
}

type CNPGInstance struct {
	PeerIdentity PeerIdentity `json:"peerIdentity"`
	PodName      string       `json:"podName"`
	PodUID       string       `json:"podUid"`
	PodIP        netip.Addr   `json:"podIp"`
}

// CNPGTopologyObservation identifies the fresh API objects used during a read.
// Kubernetes resource versions are opaque and only compared for equality.
type CNPGTopologyObservation struct {
	ClusterVersion string
	PrimaryVersion string
	StandbyVersion string
}

// ErrCNPGAddressChanged requires a complete read of the enrolled Cluster and
// both Ready Pods. It authorizes no address. Kind must re-prove placement.
var ErrCNPGAddressChanged = errors.New("enrolled CNPG Pod address changed")

type CNPGTopologyReader interface {
	ObserveCNPGTopology(context.Context, CNPGTopology) (CNPGTopologyObservation, error)
}

type cnpgObserver struct {
	topology CNPGTopology
	reader   CNPGTopologyReader
}

var cnpgDNSLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func (t CNPGTopology) Valid() bool {
	return cnpgDNSLabel.MatchString(t.Namespace) && cnpgDNSLabel.MatchString(t.ClusterName) &&
		len(t.ClusterName) <= 60 && validCNPGUID(t.ClusterUID) && t.Primary.valid() && t.Standby.valid() &&
		t.Primary.PodUID != t.ClusterUID && t.Standby.PodUID != t.ClusterUID &&
		t.Primary.PodName != t.Standby.PodName && t.Primary.PodUID != t.Standby.PodUID && t.Primary.PodIP != t.Standby.PodIP
}

func (i CNPGInstance) valid() bool {
	return cnpgDNSLabel.MatchString(i.PodName) && validCNPGUID(i.PodUID) && i.PeerIdentity == PeerIdentity("cnpg-"+i.PodUID) &&
		i.PodIP.IsGlobalUnicast() && !i.PodIP.Is4In6() && i.PodIP.Zone() == ""
}

func validCNPGUID(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && id != uuid.Nil && id.String() == value
}

func (o cnpgObserver) observe(ctx context.Context) (CNPGTopologyObservation, error) {
	observation, err := o.reader.ObserveCNPGTopology(ctx, o.topology)
	if err == ErrCNPGAddressChanged {
		return CNPGTopologyObservation{}, err
	}
	if err != nil || observation.ClusterVersion == "" || observation.PrimaryVersion == "" || observation.StandbyVersion == "" {
		return CNPGTopologyObservation{}, errPostgresUnproven
	}
	return observation, nil
}

func (t CNPGTopology) matchesGrant(a Admission) bool {
	return a.PrimaryPeerIdentity == t.Primary.PeerIdentity && a.Standby.PeerIdentity == t.Standby.PeerIdentity &&
		a.Primary.ServerAddress == t.Primary.PodIP.String() && a.Standby.ApplicationName == t.Standby.PodName &&
		physicalSlot.MatchString(a.Standby.Channel)
}

func (t CNPGTopology) matchesSender(sample streamSample) bool {
	return sample.clientAddress == t.Standby.PodIP.String() && sample.pid > 0 && !sample.backendStart.IsZero()
}

func (t CNPGTopology) readWriteService() string {
	return t.ClusterName + "-rw"
}

func (t CNPGTopology) matchesSQLHost(host, service string, instance CNPGInstance) bool {
	if host == instance.PodIP.String() || host == service || host == service+"."+t.Namespace || host == service+"."+t.Namespace+".svc" {
		return true
	}
	domain, ok := strings.CutPrefix(host, service+"."+t.Namespace+".svc.")
	if !ok || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if !cnpgDNSLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func (t CNPGTopology) configureDial(config *pgxpool.Config, identity PeerIdentity) bool {
	instance, service := t.Primary, t.readWriteService()
	if identity == t.Standby.PeerIdentity {
		instance, service = t.Standby, t.ClusterName+"-ro"
	}
	conn := config.ConnConfig
	host := conn.Host
	if conn.Port != 5432 || !t.matchesSQLHost(host, service, instance) {
		return false
	}
	// Keep pgx's TLS verification name. The enrolled Kubernetes address is
	// the TCP destination even when the configured hostname is a CNPG Service.
	ip := instance.PodIP.String()
	address := net.JoinHostPort(ip, strconv.Itoa(int(conn.Port)))
	conn.LookupFunc = func(_ context.Context, lookup string) ([]string, error) {
		if lookup != host {
			return nil, errPostgresUnproven
		}
		return []string{ip}, nil
	}
	conn.DialFunc = func(ctx context.Context, network, destination string) (net.Conn, error) {
		if network != "tcp" || destination != address {
			return nil, errPostgresUnproven
		}
		return (&net.Dialer{}).DialContext(ctx, network, destination)
	}
	return true
}

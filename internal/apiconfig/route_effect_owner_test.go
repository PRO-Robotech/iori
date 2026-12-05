// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"testing"
	"time"
)

func TestRouteEffectOwnerProfileBindsControlAndUpstreams(t *testing.T) {
	profile := routeEffectConfiguration{
		Version: 1, InstallationID: "fixture", TargetID: "route-target", Timeout: Duration(3 * time.Second),
		Control: ControllerListener{Address: "0.0.0.0:8443"},
		Controller: effectController{
			ID: "controller-a", ControlPeerURI: "spiffe://fixture.test/controller/control", BearerFile: "/material/controller-bearer",
			Connection: ReadOwner{PeerURI: "spiffe://fixture.test/iori/private"},
		},
		Slot: retiredRouteSlot{AccountID: "account-a", ProjectID: "project-a", ApplicationID: "iap-00000000000000001",
			EnvironmentID: "ien-00000000000000001", RouteID: "route-a", RouteVersion: "v1"},
		Signer: effectSigner{SeedFile: "/material/fence-signing-seed"},
		WAL:    WALConfig{Owner: ReadOwner{PeerURI: "spiffe://fixture.test/wal/owner"}},
	}
	scope, peers, err := profile.validate(true)
	if err != nil || scope.TargetID != "route-target" || scope.Address.EnvironmentID != profile.Slot.EnvironmentID ||
		scope.RouteVersion != "v1" || len(peers) != 3 {
		t.Fatalf("installed control profile = %+v (%v), peers=%v", scope, err, peers)
	}
	for _, tc := range []struct {
		name   string
		modify func(*routeEffectConfiguration)
	}{
		{"same controller and upstream peer", func(p *routeEffectConfiguration) { p.Controller.Connection.PeerURI = p.Controller.ControlPeerURI }},
		{"same target and WAL peer", func(p *routeEffectConfiguration) { p.WAL.Owner.PeerURI = p.Controller.Connection.PeerURI }},
		{"loopback-only Kubernetes listener", func(p *routeEffectConfiguration) { p.Control.Address = "127.0.0.1:8443" }},
		{"shared signing and bearer file", func(p *routeEffectConfiguration) { p.Signer.SeedFile = p.Controller.BearerFile }},
		{"missing route version", func(p *routeEffectConfiguration) { p.Slot.RouteVersion = "" }},
		{"unbounded request budget", func(p *routeEffectConfiguration) { p.Timeout = Duration(16 * time.Second) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			copy := profile
			tc.modify(&copy)
			if _, _, err := copy.validate(true); err == nil {
				t.Fatal("invalid control profile passed startup validation")
			}
		})
	}
	t.Run("verified pool uses separate pinned peers", func(t *testing.T) {
		copy := profile
		copy.Pool = &routePoolProfile{WorkloadTargetID: "workload-target",
			Placement: ReadOwner{PeerURI: "spiffe://fixture.test/placement/owner"},
			Workload:  ReadOwner{PeerURI: "spiffe://fixture.test/workload/owner"},
		}
		_, peers, err := copy.validate(true)
		if err != nil || len(peers) != 5 || peers[3] != copy.Pool.Placement.PeerURI || peers[4] != copy.Pool.Workload.PeerURI {
			t.Fatalf("verified pool profile peers = %v: %v", peers, err)
		}
		copy.Pool.Workload.PeerURI = copy.Controller.ControlPeerURI
		if _, _, err := copy.validate(true); err == nil {
			t.Fatal("control identity was accepted as the workload authority")
		}
		copy.Pool.Workload.PeerURI = "spiffe://fixture.test/workload/owner"
		copy.Pool.WorkloadTargetID = ""
		if _, _, err := copy.validate(true); err == nil {
			t.Fatal("pool without a pinned workload target passed validation")
		}
	})
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/rolloutbridge"
	"github.com/PRO-Robotech/iori/internal/routeledger"
)

type routeRolloutProfile struct {
	Slots []routeRolloutSlotProfile `json:"slots"`
}

type routeRolloutSlotProfile struct {
	TargetID        string    `json:"targetId"`
	ClusterID       string    `json:"clusterId"`
	NamespaceUID    string    `json:"namespaceUid"`
	DeploymentUID   string    `json:"deploymentUid"`
	PermitPeerURI   string    `json:"permitPeerUri"`
	ObserverPeerURI string    `json:"observerPeerUri,omitempty"`
	SettlementOwner ReadOwner `json:"settlementOwner"`
}

type rolloutSettlementReaders map[string]*rolloutbridge.SettlementClient

func (r rolloutSettlementReaders) ConfirmSlotSettlement(ctx context.Context, scope routeledger.Scope,
	edit routeledger.SlotEdit) (routeledger.SlotEditResult, error) {
	reader := r[edit.Slot.TargetID]
	if reader == nil {
		return "", routeledger.ErrUnavailable
	}
	return reader.ConfirmSlotSettlement(ctx, scope, edit)
}

func (p routeRolloutProfile) install(config *routeledger.FenceOwnerConfig, timeout time.Duration, reserved []string) error {
	readers := make(rolloutSettlementReaders, len(p.Slots))
	for _, slot := range p.Slots {
		if readers[slot.TargetID] != nil {
			return errors.New("route rollout requires two distinct workload targets")
		}
		transport, err := loadWorkloadOwnerTransport(slot.SettlementOwner, timeout, reserved...)
		if err != nil {
			return err
		}
		reserved = append(reserved, transport.ClientCertificate.Leaf.URIs[0].String())
		reader, err := rolloutbridge.NewSettlementClient(transport)
		if err != nil {
			return err
		}
		readers[slot.TargetID] = reader
		config.RolloutSlots = append(config.RolloutSlots, routeledger.DeploymentSlot{
			TargetID: slot.TargetID, ClusterID: slot.ClusterID, NamespaceUID: slot.NamespaceUID, DeploymentUID: slot.DeploymentUID})
	}
	config.SlotSettlement = readers
	return nil
}

func (p routeRolloutProfile) allowRolloutPeers(server *http.Server) error {
	for _, slot := range p.Slots {
		if slot.ObserverPeerURI == "" {
			continue
		}
		for _, certificate := range server.TLSConfig.Certificates {
			if certificate.Leaf == nil {
				return errors.New("route rollout requires the route listener certificate identity")
			}
			for _, uri := range certificate.Leaf.URIs {
				if uri.String() == slot.ObserverPeerURI {
					return errors.New("route rollout requires an observer identity separate from the route listener")
				}
			}
		}
	}
	controller := server.TLSConfig.VerifyConnection
	server.TLSConfig.MinVersion = tls.VersionTLS13
	server.TLSConfig.VerifyConnection = func(state tls.ConnectionState) error {
		controllerErr := controller(state)
		if controllerErr == nil {
			return nil
		}
		if len(state.VerifiedChains) > 0 && len(state.PeerCertificates) > 0 {
			for _, slot := range p.Slots {
				if ownerhttp.MatchesPeerURI(state.PeerCertificates[0], slot.PermitPeerURI) ||
					(slot.ObserverPeerURI != "" && ownerhttp.MatchesPeerURI(state.PeerCertificates[0], slot.ObserverPeerURI)) {
					return nil
				}
			}
		}
		return controllerErr
	}
	return nil
}

func (p routeRolloutProfile) withRolloutReaders(control http.Handler, owner interface {
	rolloutbridge.PermitReader
	rolloutbridge.AppliedReader
},
	scope routeledger.Scope, timeout time.Duration) (http.Handler, error) {
	permitReaders := make(map[string]http.Handler, len(p.Slots))
	appliedReaders := make(map[string]http.Handler, len(p.Slots))
	for _, slot := range p.Slots {
		permit, err := rolloutbridge.NewPermitHandler(rolloutbridge.HandlerConfig{Scope: scope, TargetID: slot.TargetID,
			PeerURI: slot.PermitPeerURI, Timeout: timeout}, owner)
		if err != nil {
			return nil, err
		}
		permitReaders[slot.PermitPeerURI] = permit
		if slot.ObserverPeerURI == "" {
			continue
		}
		applied, err := rolloutbridge.NewAppliedHandler(rolloutbridge.HandlerConfig{Scope: scope, TargetID: slot.TargetID,
			PeerURI: slot.ObserverPeerURI, Timeout: timeout}, owner)
		if err != nil {
			return nil, err
		}
		appliedReaders[slot.ObserverPeerURI] = applied
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var readers map[string]http.Handler
		switch r.URL.EscapedPath() {
		case rolloutbridge.PermitPath:
			readers = permitReaders
		case rolloutbridge.AppliedPath:
			readers = appliedReaders
		}
		if len(readers) == 0 {
			control.ServeHTTP(w, r)
			return
		}
		if r.TLS != nil && ownerhttp.PeerValidAt(*r.TLS, time.Now()) {
			for peer, reader := range readers {
				if ownerhttp.MatchesPeerURI(r.TLS.PeerCertificates[0], peer) {
					reader.ServeHTTP(w, r)
					return
				}
			}
		}
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "forbidden", http.StatusForbidden)
	}), nil
}

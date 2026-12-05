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

func (p routeRolloutProfile) allowPermitPeers(server *http.Server) {
	controller := server.TLSConfig.VerifyConnection
	server.TLSConfig.MinVersion = tls.VersionTLS13
	server.TLSConfig.VerifyConnection = func(state tls.ConnectionState) error {
		controllerErr := controller(state)
		if controllerErr == nil {
			return nil
		}
		if len(state.VerifiedChains) > 0 && len(state.PeerCertificates) > 0 {
			for _, slot := range p.Slots {
				if ownerhttp.MatchesPeerURI(state.PeerCertificates[0], slot.PermitPeerURI) {
					return nil
				}
			}
		}
		return controllerErr
	}
}

func (p routeRolloutProfile) withPermitReaders(control http.Handler, owner rolloutbridge.PermitReader,
	scope routeledger.Scope, timeout time.Duration) (http.Handler, error) {
	readers := make(map[string]http.Handler, len(p.Slots))
	for _, slot := range p.Slots {
		handler, err := rolloutbridge.NewPermitHandler(rolloutbridge.HandlerConfig{Scope: scope, TargetID: slot.TargetID,
			PeerURI: slot.PermitPeerURI, Timeout: timeout}, owner)
		if err != nil {
			return nil, err
		}
		readers[slot.PermitPeerURI] = handler
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.EscapedPath() != rolloutbridge.PermitPath {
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

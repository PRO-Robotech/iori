// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"slices"

	"github.com/PRO-Robotech/iori/internal/apigrpc"
	"github.com/PRO-Robotech/iori/internal/controllertransport"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/vaultpath"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

type vaultWorkloadRemoteScope struct {
	Slot    string                         `json:"slot"`
	Opening scopedObservationOpeningConfig `json:"opening"`
}

func (cfg vaultWorkloadRouteConfiguration) scopedRouteConfig(observation vaultkv.Endpoint) workloadfederation.ScopedGuardRouteConfig {
	slot := cfg.Observation.Slot
	return workloadfederation.ScopedGuardRouteConfig{
		Observation: workloadfederation.ObservationInstallation{InstallationID: cfg.InstallationID,
			ClusterID: slot.ClusterID, FederationAudience: cfg.KanameIssuer, Vault: observation},
		Address: store.Address{AccountID: slot.AccountID, ProjectID: slot.ProjectID,
			ApplicationID: slot.ApplicationID, EnvironmentID: slot.EnvironmentID},
		TargetID: cfg.Observation.TargetID, ComponentID: slot.ComponentID,
		NamespaceUID: slot.NamespaceUID, ServiceAccountUID: slot.ServiceAccountUID, DeploymentUID: slot.DeploymentUID,
	}
}

func (cfg vaultWorkloadRouteConfiguration) openRemoteGuardObservation(guard, observation vaultkv.Endpoint,
	reservedPeers []string, identities []vaultRouteIdentity, readback workloadfederation.RemoteScopedDeploymentReadback,
) (vaultpath.ScopedWorkloadProjectionReader, error) {
	installed := cfg.ScopedObservation
	controller := cfg.Observation.Controller
	if installed == nil || readback == nil || !validMaterialPath(controller.BearerFile) ||
		controller.PrivateAudience == cfg.Kaname.Audience || controller.BearerFile == cfg.Observation.Kubernetes.TokenFile ||
		controller.BearerFile == cfg.Observation.Material.Kubernetes.ReadTokenFile {
		return nil, errors.New("remote scoped Guard requires a separate private API credential")
	}
	origin, err := ioriclient.NormalizeOrigin(controller.Connection.Origin)
	if err != nil || origin != controller.Connection.Origin {
		return nil, errors.New("remote scoped Guard requires an exact private API origin")
	}
	peers := append(slices.Clone(reservedPeers), controller.Connection.PeerURI)
	transport, err := loadWorkloadOwnerTransport(controller.Connection, cfg.Timeout.Value(), peers...)
	if err != nil {
		return nil, err
	}
	transport.MinTLSVersion = tls.VersionTLS13
	identities = append(slices.Clone(identities), vaultRouteIdentity{&transport.ClientCertificate, x509.ExtKeyUsageClientAuth})
	if err := separateVaultRouteIdentities(peers, identities); err != nil {
		return nil, err
	}
	if !ownerhttp.MatchesPeerURI(transport.ClientCertificate.Leaf, installed.Opening.CoordinatorURI) {
		return nil, errors.New("remote scoped Guard certificate does not match the installed observation coordinator")
	}
	if key, ok := transport.ClientCertificate.Leaf.PublicKey.(ed25519.PublicKey); ok {
		encoded := base64.RawURLEncoding.EncodeToString(key)
		if cfg.Proof.Key.PublicKey == encoded || installed.Opening.PublicKey == encoded ||
			slices.ContainsFunc(installed.Opening.Steps, func(step scopedObservationStepConfig) bool { return step.PublicKey == encoded }) {
			return nil, errors.New("remote scoped Guard requires a TLS key separate from proof and receipt signing")
		}
	}
	route := cfg.scopedRouteConfig(observation)
	trust, public, err := installed.Opening.load(cfg.InstallationID, workloadobservation.ObservationOpeningScopePin{
		Address: route.Address, ClusterID: route.Observation.ClusterID, ControllerID: controller.ID,
		WorkloadTargetID: route.TargetID, ComponentID: route.ComponentID,
	})
	if err != nil {
		return nil, err
	}
	openings, err := workloadobservation.NewObservationOpeningVerifier(trust, public)
	if err != nil {
		return nil, err
	}
	bearer, err := controllertransport.NewCredentialCandidateReader(controller.ID, route.Address.AccountID,
		controller.PrivateAudience, effectTokenFile(controller.BearerFile, false))
	if err != nil {
		return nil, err
	}
	coordinator, err := apigrpc.NewObservationGuardClient(apigrpc.ObservationOwnerClientConfig{
		Owner: transport, Slot: installed.Slot, Credential: bearer,
	})
	if err != nil {
		return nil, err
	}
	observer, err := workloadfederation.NewRemoteScopedDeploymentGuardDriver(coordinator, openings, readback)
	if err != nil {
		return nil, err
	}
	return workloadfederation.NewRemoteScopedWorkloadRouteObserver(guard, route, observer)
}

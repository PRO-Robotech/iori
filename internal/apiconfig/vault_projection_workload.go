// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"slices"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jobeffectapi"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jobplatform"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
)

type projectionWorkloadSlot struct {
	AccountID          string                        `json:"accountId"`
	ProjectID          string                        `json:"projectId"`
	ApplicationID      string                        `json:"applicationId"`
	EnvironmentID      string                        `json:"environmentId"`
	ClusterID          string                        `json:"clusterId"`
	ComponentID        string                        `json:"componentId"`
	OwnerID            string                        `json:"ownerId"`
	TargetID           string                        `json:"targetId"`
	NamespaceUID       string                        `json:"namespaceUid"`
	ServiceAccountUID  string                        `json:"serviceAccountUid"`
	ServiceAccountID   string                        `json:"serviceAccountId"`
	ClientID           string                        `json:"clientId"`
	ProfileID          string                        `json:"profileId"`
	ProfileDigest      string                        `json:"profileDigest"`
	VaultAudience      string                        `json:"vaultAudience"`
	FederationAudience string                        `json:"federationAudience"`
	Material           workloadPlanMaterialAuthority `json:"material"`
	PlanOwner          ReadOwner                     `json:"planOwner"`
	Job                *projectionWorkloadJob        `json:"job,omitempty"`
	Deployment         *projectionWorkloadDeployment `json:"deployment,omitempty"`
}

type projectionWorkloadJob struct {
	ControllerID string    `json:"controllerId"`
	ActiveOwner  ReadOwner `json:"activeOwner"`
}

type projectionWorkloadDeployment struct {
	Controller   effectController `json:"controller"`
	ProfileOwner ReadOwner        `json:"profileOwner"`
	FenceOwner   ReadOwner        `json:"fenceOwner"`
}

func (w projectionWorkloadSlot) slotPin() vaultprojection.WorkloadSlotConfig {
	return vaultprojection.WorkloadSlotConfig{
		Address: store.Address{AccountID: w.AccountID, ProjectID: w.ProjectID, ApplicationID: w.ApplicationID, EnvironmentID: w.EnvironmentID},
		OwnerID: w.OwnerID, TargetID: w.TargetID, ClusterID: w.ClusterID, ComponentID: w.ComponentID,
		NamespaceUID: w.NamespaceUID, ServiceAccountUID: w.ServiceAccountUID, ServiceAccountID: w.ServiceAccountID,
		ClientID: w.ClientID, ProfileID: w.ProfileID, ProfileDigest: w.ProfileDigest,
		VaultAudience: w.VaultAudience, FederationAudience: w.FederationAudience,
	}
}

func (c vaultProjectionOwnerConfig) openWorkloadSlot(w projectionWorkloadSlot, bindings vaultprojection.RuntimeBindingAuthority,
	database vaultprojection.DatabaseBindingAuthority, reserved []string, upstreamIdentities []vaultRouteIdentity,
) (*vaultprojection.WorkloadSlot, func(), error) {
	config, pin := c.projectionConfig(), w.slotPin()
	material := w.Material
	issuer, audienceAllowed := c.Vault.Profile.Issuer, c.Vault.Profile.AllowsAudience(w.VaultAudience)
	if c.Vault.OpenBao != nil {
		issuer, audienceAllowed = c.Vault.OpenBao.Issuer, c.Vault.OpenBao.AllowsAudience(w.VaultAudience)
	}
	if (w.Job == nil) == (w.Deployment == nil) || c.Vault.SubjectEntityIDs["service_account:"+w.ServiceAccountID] == "" ||
		issuer != w.FederationAudience || !audienceAllowed ||
		material.VaultOrigin != config.Endpoint.Origin || material.VaultNamespace != config.Endpoint.Namespace ||
		material.IoriKVMount != config.Endpoint.KVMount || material.ClusterID != w.ClusterID || material.Issuer != w.FederationAudience ||
		material.KeyID != w.ClientID || material.Subjects[w.AccountID+"/"+w.ApplicationID] != "service_account:"+w.ServiceAccountID ||
		material.ProtectedOwnerOrigin == "" {
		return nil, nil, errors.New("Vault workload projection requires a pinned slot, its enrolled identity and protected material")
	}
	verify, err := material.load(config.InstallationID, c.Timeout.Value())
	if err != nil {
		return nil, nil, err
	}
	owners := []ReadOwner{w.PlanOwner}
	if w.Job != nil {
		owners = append(owners, w.Job.ActiveOwner)
	} else {
		owners = append(owners, w.Deployment.Controller.Connection, w.Deployment.ProfileOwner, w.Deployment.FenceOwner)
	}
	peers := slices.Clone(reserved)
	if w.Deployment != nil && w.Deployment.Controller.ControlPeerURI != "" {
		peers = append(peers, w.Deployment.Controller.ControlPeerURI)
	}
	for i, source := range owners {
		if !exactHTTPSOrigin(source.Origin) || source.Origin == config.Endpoint.Origin {
			return nil, nil, errors.New("Vault workload projection requires separate workload owners")
		}
		// The plan and corroborating profile use different client identities
		// against the same authenticated workload-plan reader.
		if w.Deployment != nil && i == 2 && source.Origin == owners[0].Origin && source.PeerURI == owners[0].PeerURI {
			continue
		}
		if slices.Contains(peers, source.PeerURI) {
			return nil, nil, errors.New("Vault workload projection requires separate workload owners")
		}
		peers = append(peers, source.PeerURI)
	}
	connections := make([]ownerhttp.Config, len(owners))
	identities := slices.Clone(upstreamIdentities)
	for i, source := range owners {
		conn, err := loadWorkloadOwnerTransport(source, c.Timeout.Value(), peers...)
		if err != nil {
			return nil, nil, err
		}
		conn.MinTLSVersion = tls.VersionTLS13
		connections[i] = conn
		identities = append(identities, vaultRouteIdentity{&connections[i].ClientCertificate, x509.ExtKeyUsageClientAuth})
	}
	if err := separateVaultRouteIdentities(peers, identities); err != nil {
		return nil, nil, err
	}
	if w.Job != nil {
		pin.ControllerID = w.Job.ControllerID
		plans, err := jobplatform.NewProtectedJobDeliveryClient(jobplatform.ProtectedJobDeliveryClientConfig{Owner: connections[0],
			Scope:        jobledger.Scope{InstallationID: config.InstallationID, Address: pin.Address, OwnerID: pin.OwnerID, TargetID: pin.TargetID},
			ControllerID: pin.ControllerID, ComponentID: pin.ComponentID})
		if err != nil {
			return nil, nil, err
		}
		active, err := jobeffectapi.NewActiveRunClient(connections[1])
		if err != nil {
			plans.Close()
			return nil, nil, err
		}
		slot, err := vaultprojection.NewJobWorkloadSlot(config, pin, bindings, plans, active, verify, database)
		if err != nil {
			plans.Close()
			return nil, nil, err
		}
		return slot, plans.Close, nil
	}
	target := store.FenceTarget{Kind: "workloads", TargetID: pin.TargetID}
	plans, err := effectreadback.NewWorkloadPlanClient(effectreadback.WorkloadPlanConfig{
		InstallationID: config.InstallationID, Target: target, Owner: connections[0]})
	if err != nil {
		return nil, nil, err
	}
	profiles, err := effectreadback.NewWorkloadProfileReader(effectreadback.WorkloadPlanConfig{
		InstallationID: config.InstallationID, Target: target, Owner: connections[2], OrderedProfileRead: true}, verify)
	if err != nil {
		return nil, nil, err
	}
	fence, err := effectreadback.NewWorkloadFenceClient(effectreadback.WorkloadPlanConfig{
		InstallationID: config.InstallationID, Target: target, Owner: connections[3]})
	if err != nil {
		return nil, nil, err
	}
	if !validMaterialPath(w.Deployment.Controller.BearerFile) || w.Deployment.Controller.BearerFile == material.Kubernetes.ReadTokenFile {
		return nil, nil, errors.New("Vault workload target reader requires a separate credential file")
	}
	conn := connections[1]
	controller, err := controllertarget.Open(controllertarget.Config{Origin: conn.Origin, PeerURI: conn.PeerURI, RootCAs: conn.RootCAs,
		ClientCertificate: conn.ClientCertificate, Timeout: c.Timeout.Value(), ControllerID: w.Deployment.Controller.ID,
		PrivateAudience: w.Deployment.Controller.PrivateAudience, AccountID: pin.Address.AccountID,
		Credential: effectTokenFile(w.Deployment.Controller.BearerFile, false)})
	if err != nil {
		return nil, nil, err
	}
	slot, err := vaultprojection.NewDeploymentWorkloadSlot(config, pin, bindings, controller, plans, profiles, fence, database)
	if err != nil {
		_ = controller.Close()
		return nil, nil, err
	}
	return slot, func() { _ = controller.Close() }, nil
}

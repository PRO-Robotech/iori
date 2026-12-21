// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"slices"

	"github.com/PRO-Robotech/iori/internal/apigrpc"
	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/controllertransport"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jobeffectapi"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jobplatform"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/scopedplan"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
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
	Controller   effectController                `json:"controller"`
	ProfileOwner ReadOwner                       `json:"profileOwner"`
	FenceOwner   ReadOwner                       `json:"fenceOwner"`
	ManagedACL   *projectionManagedDeploymentACL `json:"managedAcl,omitempty"`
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

func usesManagedDeploymentACL(w projectionWorkloadSlot) bool {
	return w.Deployment != nil && w.Deployment.ManagedACL != nil
}

func (c vaultProjectionOwnerConfig) controllerWorkloadEnrolled(w projectionWorkloadSlot) bool {
	profile := c.Vault.workloadOpenBao
	return profile != nil && profile.Issuer == w.FederationAudience && profile.AllowsAudience(w.VaultAudience) &&
		w.ClientID != "" && c.Vault.workloadClients["service_account:"+w.ServiceAccountID] == w.ClientID
}

func (c vaultProjectionOwnerConfig) workloadSlotEnrolled(w projectionWorkloadSlot) bool {
	if c.Proof != nil && c.Proof.ControllerAuthority != nil ||
		c.Vault.workloadOpenBao != nil && c.Vault.workloadOpenBao.AllowsAudience(w.VaultAudience) {
		return c.controllerWorkloadEnrolled(w)
	}
	issuer, audienceAllowed := c.Vault.Profile.Issuer, c.Vault.Profile.AllowsAudience(w.VaultAudience)
	if c.Vault.OpenBao != nil {
		issuer, audienceAllowed = c.Vault.OpenBao.Issuer, c.Vault.OpenBao.AllowsAudience(w.VaultAudience)
	}
	return issuer == w.FederationAudience && audienceAllowed && c.Vault.SubjectEntityIDs["service_account:"+w.ServiceAccountID] != ""
}

func (c vaultProjectionOwnerConfig) openWorkloadSlot(w projectionWorkloadSlot, bindings vaultprojection.RuntimeBindingAuthority,
	database vaultprojection.DatabaseBindingAuthority, runtime ownerhttp.Config, reserved []string, upstreamIdentities []vaultRouteIdentity,
	metadata *installedVaultProjectionMetadata,
) (*vaultprojection.WorkloadSlot, func(), error) {
	config, pin := c.projectionConfig(), w.slotPin()
	material := w.Material
	if (w.Job == nil) == (w.Deployment == nil) || !c.workloadSlotEnrolled(w) ||
		material.VaultOrigin != config.Endpoint.Origin || material.VaultNamespace != config.Endpoint.Namespace ||
		material.IoriKVMount != config.Endpoint.KVMount || material.ClusterID != w.ClusterID || material.Issuer != w.FederationAudience ||
		material.KeyID != w.ClientID || material.Subjects[w.AccountID+"/"+w.ApplicationID] != "service_account:"+w.ServiceAccountID ||
		material.ProtectedOwnerOrigin == "" {
		return nil, nil, errors.New("Vault workload projection requires a pinned slot, its enrolled identity and protected material")
	}
	managedACL := usesManagedDeploymentACL(w)
	var verify effectreadback.WorkloadProfileVerifier
	if !managedACL {
		var err error
		verify, err = material.loadCentralVerifier(config.InstallationID, w.TargetID, deliveryProjectionCaller, c.Timeout.Value())
		if err != nil {
			return nil, nil, err
		}
	}
	owners := []ReadOwner{w.PlanOwner}
	if managedACL {
		if c.Proof != nil || w.PlanOwner != (ReadOwner{}) || w.Deployment.ProfileOwner != (ReadOwner{}) ||
			w.Deployment.Controller != (effectController{}) {
			return nil, nil, errors.New("managed Deployment ACL uses the installed projection authority and fence reader")
		}
		owners = []ReadOwner{w.Deployment.FenceOwner}
	} else if w.Job != nil {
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
	if metadata != nil {
		if err := metadata.checkSeparation(w, peers, identities); err != nil {
			return nil, nil, err
		}
	} else if err := separateVaultRouteIdentities(peers, identities); err != nil {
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
	if managedACL {
		return c.openManagedDeploymentACL(w, config, pin, target, runtime, connections[0], bindings, database)
	}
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
	controller, err := c.openProjectionDeploymentTarget(w, connections[1])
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

func (c vaultProjectionOwnerConfig) openProjectionDeploymentTarget(w projectionWorkloadSlot, conn ownerhttp.Config) (*controllertarget.Client, error) {
	controller, material := w.Deployment.Controller, w.Material.MaterialAuthority
	if material == nil || !validMaterialPath(controller.BearerFile) || controller.BearerFile == material.TLS.KeyFile {
		return nil, errors.New("Vault workload target reader requires a separate credential file")
	}
	return controllertarget.Open(controllertarget.Config{Origin: conn.Origin, PeerURI: conn.PeerURI, RootCAs: conn.RootCAs,
		ClientCertificate: conn.ClientCertificate, Timeout: c.Timeout.Value(), ControllerID: controller.ID,
		PrivateAudience: controller.PrivateAudience, AccountID: w.AccountID,
		Credential: effectTokenFile(controller.BearerFile, false)})
}

type vaultProjectionMetadataOwner struct {
	Slot            string                         `json:"slot"`
	Coordinator     ReadOwner                      `json:"coordinator"`
	Plan            ReadOwner                      `json:"plan"`
	PrivateClientID string                         `json:"privateClientId"`
	PrivateAudience string                         `json:"privateAudience"`
	BearerFile      string                         `json:"bearerFile"`
	Opening         scopedObservationOpeningConfig `json:"opening"`
	Receipt         scopedPlanReceiptConfig        `json:"receipt"`
}

type installedVaultProjectionMetadata struct {
	lifecycle               *apigrpc.ProjectionMetadataLifecycleClient
	plans                   *scopedplan.Client
	coordinator, plan       ownerhttp.Config
	openings                *workloadobservation.ObservationOpeningVerifier
	proofPeer               string
	walTLS                  *tls.Config
	checkControllerIdentity func(*x509.Certificate) error
}

func (c vaultProjectionOwnerConfig) loadProjectionMetadataClients(ctx context.Context, w projectionWorkloadSlot) (*installedVaultProjectionMetadata, error) {
	if err := c.validateControllerDeploymentProof(); err != nil {
		return nil, err
	}
	p := c.Proof.ProjectionMetadata
	control := w.Deployment.Controller
	if p == nil || !c.controllerWorkloadEnrolled(w) || !jwsv1.ValidID(control.ID) || !jwsv1.ValidID(p.Slot) || !jwsv1.ValidID(p.PrivateClientID) || p.PrivateClientID == w.ClientID ||
		p.PrivateAudience != control.PrivateAudience || p.PrivateAudience == w.VaultAudience || p.PrivateAudience == w.FederationAudience ||
		!exactHTTPSOrigin(p.Coordinator.Origin) || !exactHTTPSOrigin(p.Plan.Origin) || p.Plan.Origin == p.Coordinator.Origin ||
		p.Plan.Origin == c.Vault.Origin || p.Coordinator.Origin == c.Vault.Origin ||
		p.Coordinator.Origin != control.Connection.Origin || p.Coordinator.PeerURI != control.Connection.PeerURI {
		return nil, errors.New("Vault projection metadata requires a dedicated private client on the installed Iori listener and an exact Plan owner")
	}
	if err := c.checkProjectionMetadataFiles(p, w); err != nil {
		return nil, err
	}
	pin := w.slotPin()
	scope := workloadobservation.ObservationOpeningScopePin{Address: pin.Address, ClusterID: pin.ClusterID, ControllerID: control.ID,
		WorkloadTargetID: pin.TargetID, ComponentID: pin.ComponentID}
	trust, key, err := p.Opening.loadProjectionMetadata(c.InstallationID, scope)
	if err != nil {
		return nil, err
	}
	openings, err := workloadobservation.NewProjectionMetadataOpeningVerifier(trust, key)
	if err != nil {
		return nil, err
	}
	signer, err := p.loadReceipt(openings)
	if err != nil {
		return nil, err
	}
	coordinator, err := loadWorkloadOwnerTransport(p.Coordinator, c.Timeout.Value())
	if err != nil {
		return nil, err
	}
	plan, err := loadWorkloadOwnerTransport(p.Plan, c.Timeout.Value())
	if err != nil {
		return nil, err
	}
	coordinator.MinTLSVersion, plan.MinTLSVersion = tls.VersionTLS13, tls.VersionTLS13
	credential, err := controllertransport.NewCredentialCandidateReader(control.ID, w.AccountID,
		p.PrivateAudience, effectTokenFile(p.BearerFile, false))
	if err != nil {
		return nil, err
	}
	if _, err := credential(ctx); err != nil {
		return nil, errors.New("could not load the Vault projection metadata private credential")
	}
	leaf := coordinator.ClientCertificate.Leaf
	identity := workloadobservation.ProjectionMetadataIdentity{PeerURI: leaf.URIs[0].String(),
		PeerKeySHA256: sha256.Sum256(leaf.RawSubjectPublicKeyInfo), SubjectID: "service_account:" + control.ID,
		ClientID: p.PrivateClientID, AccountID: w.AccountID}
	lifecycle, err := apigrpc.NewProjectionMetadataLifecycleClient(apigrpc.ProjectionMetadataLifecycleClientConfig{
		Transport: coordinator, Slot: p.Slot, Identity: identity, Openings: openings, ReceiptSigner: signer, Token: credential,
	})
	if err != nil {
		return nil, err
	}
	planOwner, _ := openings.ProjectionMetadataStepOwner(2)
	planLeaf := plan.ClientCertificate.Leaf
	plans, err := scopedplan.NewProjectionMetadataClient(scopedplan.ProjectionMetadataClientConfig{
		Transport: plan, OwnerURI: planOwner.Identity, Openings: openings,
		Key: workloadfence.Key{InstallationID: c.InstallationID, OwnerID: pin.OwnerID, TargetID: pin.TargetID, Address: pin.Address},
		Route: scopedplan.ProjectionMetadataRoute{
			Slot: p.Slot, Identity: identity, CallerURI: planLeaf.URIs[0].String(), CallerKeySHA256: sha256.Sum256(planLeaf.RawSubjectPublicKeyInfo),
			Vault: c.projectionConfig().Endpoint, VaultAudience: pin.VaultAudience, ServiceAccountID: pin.ServiceAccountID, ClientID: pin.ClientID,
		},
	})
	if err != nil {
		return nil, err
	}
	return &installedVaultProjectionMetadata{lifecycle: lifecycle, plans: plans, coordinator: coordinator, plan: plan,
		openings: openings, proofPeer: c.Proof.ControllerAuthority.PeerURI}, nil
}

func (p vaultProjectionMetadataOwner) loadReceipt(openings *workloadobservation.ObservationOpeningVerifier) (*workloadobservation.OwnerReceiptSigner, error) {
	step := workloadobservation.ProjectionMetadataTransitionStep
	owner, ok := openings.ProjectionMetadataStepOwner(step)
	if !ok || owner.Identity != p.Receipt.OwnerURI {
		return nil, errors.New("Vault projection metadata requires the installed ACL receipt owner")
	}
	seed, err := readMaterial(p.Receipt.SeedFile, ed25519.SeedSize, true)
	defer clear(seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("Vault projection metadata requires a protected 32-byte receipt seed")
	}
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	signer, err := workloadobservation.NewProjectionMetadataOwnerReceiptSigner(owner, p.Receipt.KeyID, key)
	if err != nil || !openings.MatchesProjectionMetadataReceiptSigner(step, signer) {
		return nil, errors.New("Vault projection metadata receipt key must match the installed ACL step")
	}
	return signer, nil
}

func (c vaultProjectionOwnerConfig) checkProjectionMetadataFiles(p *vaultProjectionMetadataOwner, w projectionWorkloadSlot) error {
	protectedFiles := []string{c.Proof.Listen.KeyFile, c.WAL.Owner.TLS.KeyFile,
		c.Database.DSNFile, w.Deployment.Controller.BearerFile,
		w.Deployment.Controller.Connection.TLS.KeyFile, w.Deployment.FenceOwner.TLS.KeyFile, w.Deployment.ProfileOwner.TLS.KeyFile,
		w.PlanOwner.TLS.KeyFile}
	if material := w.Material.MaterialAuthority; material != nil {
		protectedFiles = append(protectedFiles, material.TLS.KeyFile)
	}
	for _, upstream := range []*ReadOwner{c.Runtime, c.DatabaseOwner} {
		if upstream != nil {
			protectedFiles = append(protectedFiles, upstream.TLS.KeyFile)
		}
	}
	for _, file := range []string{p.BearerFile, p.Receipt.SeedFile, p.Coordinator.TLS.KeyFile, p.Plan.TLS.KeyFile,
		c.Proof.ControllerAuthority.TLS.KeyFile} {
		if !validMaterialPath(file) || slices.Contains(protectedFiles, file) {
			return errors.New("Vault projection metadata requires distinct protected private credential files")
		}
		protectedFiles = append(protectedFiles, file)
	}
	return nil
}

func (m *installedVaultProjectionMetadata) checkSeparation(w projectionWorkloadSlot, peers []string, identities []vaultRouteIdentity) error {
	if slices.Contains(peers, m.plan.PeerURI) {
		if (m.plan.PeerURI != w.PlanOwner.PeerURI || m.plan.Origin != w.PlanOwner.Origin) &&
			(m.plan.PeerURI != w.Deployment.ProfileOwner.PeerURI || m.plan.Origin != w.Deployment.ProfileOwner.Origin) {
			return errors.New("Vault projection metadata Plan cannot use another owner's registered peer")
		}
	} else {
		peers = append(peers, m.plan.PeerURI)
	}
	material, err := w.Material.centralOwner()
	if err != nil {
		return err
	}
	materialTLS, err := loadKeyPair(material.TLS.CertificateFile, material.TLS.KeyFile)
	if err != nil {
		return err
	}
	identities = append(identities, vaultRouteIdentity{&m.coordinator.ClientCertificate, x509.ExtKeyUsageClientAuth},
		vaultRouteIdentity{&m.plan.ClientCertificate, x509.ExtKeyUsageClientAuth},
		vaultRouteIdentity{&materialTLS, x509.ExtKeyUsageClientAuth})
	if err := separateVaultRouteIdentities(peers, identities); err != nil {
		return err
	}
	for _, identity := range identities {
		if key, ok := identity.certificate.Leaf.PublicKey.(ed25519.PublicKey); ok && m.openings.UsesSigningKey(key) {
			return errors.New("Vault projection metadata requires separate observation signing and TLS keys")
		}
	}
	check := controllerProofIdentitySeparation(append(slices.Clone(peers), m.proofPeer, material.PeerURI), identities)
	m.checkControllerIdentity = func(leaf *x509.Certificate) error {
		if err := check(leaf); err != nil {
			return err
		}
		if key, ok := leaf.PublicKey.(ed25519.PublicKey); ok && m.openings.UsesSigningKey(key) {
			return errors.New("controller Vault proof requires a key separate from metadata signing")
		}
		return nil
	}
	return nil
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/x509"
	"errors"
	"slices"
	"strings"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

type projectionNativeWorkloads struct {
	ClusterID            string                        `json:"clusterId"`
	TargetID             string                        `json:"targetId"`
	SubjectTokenAudience string                        `json:"subjectTokenAudience"`
	Render               effectRendering               `json:"render"`
	Registry             registryOwnerUpstream         `json:"registry"`
	Fence                ReadOwner                     `json:"fence"`
	Job                  *projectionNativeJobWorkloads `json:"job,omitempty"`
}

type projectionNativeJobWorkloads struct {
	ControllerID            string `json:"controllerId"`
	ControllerHomeAccountID string `json:"controllerHomeAccountId"`
	PodCreatorUID           string `json:"podCreatorUid"`
}

func (c vaultProjectionOwnerConfig) nativeRegistryMaterialFiles() []string {
	selected := c.NativeWorkloads
	paths := []string{c.Database.DSNFile, c.Database.CAFile, c.CatalogFile, c.HumanPrimaryClientIDFile,
		c.Vault.CAFile, c.Vault.OpenBaoReadbackFile, selected.Render.VaultTLSCAFile}
	paths = append(paths, c.Vault.nativeCredentialFiles()...)
	if p := c.Vault.OpenBaoCertificateAuth; p != nil {
		paths = append(paths, p.Metadata.CertificateFile, p.ProfileRead.CertificateFile)
	}
	if p := c.Proof; p != nil {
		paths = append(paths, p.Listen.ClientCAFile, p.SigningKey.SeedFile)
	}
	return registryMaterialTLS(paths, append(c.projectionAuthorityTLS(), selected.Fence.TLS)...)
}

func (c *vaultProjectionOwnerConfig) openNativeWorkloadSlots(ctx context.Context, runtime ownerhttp.Config,
	bindings vaultprojection.RuntimeBindingAuthority, database vaultprojection.DatabaseBindingAuthority,
	peers []string, identities []vaultRouteIdentity, owners []ownerhttp.Config, app *vaultgrant.NativeWorkloadApplication,
) ([]*vaultprojection.WorkloadSlot, func(), error) {
	selected := c.NativeWorkloads
	openBao := c.Vault.workloadOpenBao
	if openBao == nil || len(openBao.Audiences) != 1 || !jwsv1.ValidID(selected.ClusterID) || !jwsv1.ValidID(selected.TargetID) ||
		!workloaddelivery.ValidFederatedAudiences(selected.SubjectTokenAudience, openBao.Issuer, openBao.Audiences[0]) ||
		!exactHTTPSOrigin(selected.Registry.Origin) || (runtime.Federation == nil && !exactHTTPSOrigin(selected.Fence.Origin)) ||
		slices.Contains([]string{c.Vault.Origin, runtime.Origin, c.Authority.Origin, selected.Fence.Origin}, selected.Registry.Origin) ||
		slices.Contains([]string{c.Vault.Origin, runtime.Origin, c.Authority.Origin}, selected.Fence.Origin) ||
		(slices.Contains(peers, selected.Fence.PeerURI) && !installedProxyEndpoint(selected.Fence.Origin, selected.Fence.PeerURI, installationProxyFenceOrigin)) ||
		(selected.Registry.PasswordFile != "" && selected.Registry.PasswordFile == c.Database.DSNFile) ||
		selected.Render.VaultAgentImage != "" {
		return nil, nil, errors.New("native workload ACL requires the installed OpenBao profile and separate Iori, Kubernetes readback and OCI peers")
	}
	owner := store.FenceTarget{Kind: "workloads", TargetID: selected.TargetID}
	var fence effectreadback.WorkloadFenceReader
	if runtime.Federation != nil {
		if !c.validACLTransport() {
			return nil, nil, errors.New("ACL controller cannot use a direct workload fence")
		}
		client, err := vaultprojection.NewControlClient(runtime)
		if err != nil {
			return nil, nil, err
		}
		fence = client
	} else {
		transport, err := loadWorkloadOwnerTransport(selected.Fence, c.Timeout.Value(), peers...)
		if err != nil {
			return nil, nil, err
		}
		if err := componentRouteIdentities(append(peers, selected.Fence.PeerURI),
			append(identities, vaultRouteIdentity{&transport.ClientCertificate, x509.ExtKeyUsageClientAuth}), append(owners, transport)...); err != nil {
			return nil, nil, err
		}

		fence, err = effectreadback.NewWorkloadFenceClient(effectreadback.WorkloadPlanConfig{
			InstallationID: c.InstallationID, Target: owner, Owner: transport,
		})
		if err != nil {
			return nil, nil, err
		}
	}
	catalog, err := vaultgrant.NewNativeWorkloadCatalogClient(runtime, c.InstallationID, c.Vault.ProfileDigest)
	if err != nil {
		return nil, nil, err
	}
	var scan nativeWorkloadScan
	if app == nil {
		scan, err = c.discoverNativeWorkloads(ctx, catalog)
	} else {
		scan, err = c.discoverNativeApplicationWorkloads(ctx, catalog, *app)
	}
	if err != nil {
		return nil, nil, err
	}
	if len(scan.candidates) == 0 {
		return nil, func() {}, nil
	}
	images, err := selected.Registry.open(c.Timeout.Value(), c.nativeRegistryMaterialFiles()...)
	if err != nil {
		return nil, nil, err
	}
	config := c.projectionConfig()
	slots := make([]*vaultprojection.WorkloadSlot, 0, len(scan.candidates))
	for _, candidate := range scan.candidates {
		identity := candidate.Identity
		account := identity.AccountID
		address := store.Address{AccountID: account, ProjectID: identity.ProjectID,
			ApplicationID: identity.ApplicationID, EnvironmentID: identity.EnvironmentID}
		sva, _ := strings.CutPrefix(identity.SubjectID, "service_account:")
		pin := vaultprojection.WorkloadSlotConfig{Address: address, OwnerID: owner.TargetID, TargetID: owner.TargetID,
			ClusterID: identity.ClusterID, ComponentID: identity.ComponentID, NamespaceUID: identity.NamespaceUID,
			ServiceAccountUID: identity.ServiceAccountUID, ServiceAccountID: sva, ClientID: identity.ClientID,
			ProfileID: identity.ProfileID, ProfileDigest: identity.ProfileDigest, VaultAudience: openBao.Audiences[0], FederationAudience: openBao.Issuer}
		slotConfig := config
		slotConfig.WorkloadClients = map[string]string{identity.SubjectID: identity.ClientID}
		slotConfig.RetiredWorkloadClients = nil
		if candidate.JobTargetID != "" {
			slot, err := selected.openJobACLSlot(ctx, runtime, bindings, database, catalog, candidate, slotConfig, pin, images)
			if err != nil {
				images.Close()
				return nil, nil, err
			}
			slots = append(slots, slot)
			continue
		}
		targets, err := vaultgrant.NewWorkloadTargetClient(runtime, config.InstallationID, config.ProfileDigest, identity, owner.TargetID)
		if err != nil {
			images.Close()
			return nil, nil, err
		}
		effect := workloadEffectConfiguration{Render: selected.Render, Slot: effectSlot{
			ComponentID: pin.ComponentID, ServiceAccountUID: pin.ServiceAccountUID,
			SelectorLabels: map[string]string{assignmentWorkloadEnvironmentLabel: address.EnvironmentID},
		}}
		key := workloadfence.Key{InstallationID: config.InstallationID, OwnerID: owner.TargetID, TargetID: owner.TargetID, Address: address}
		object := workloadfence.Object{ClusterID: pin.ClusterID, Namespace: account, NamespaceUID: pin.NamespaceUID,
			Name: address.EnvironmentID, UID: candidate.DeploymentUID}
		slot, err := vaultprojection.NewManagedDeploymentACLSlot(slotConfig, pin, bindings, targets, fence, nil,
			effect.rendererConfig(key, object, images, nil), selected.SubjectTokenAudience, database)
		if err != nil {
			images.Close()
			return nil, nil, err
		}
		slots = append(slots, slot)
	}
	return slots, images.Close, nil
}

func (c projectionNativeWorkloads) openJobACLSlot(ctx context.Context, runtime ownerhttp.Config, bindings vaultprojection.RuntimeBindingAuthority,
	database vaultprojection.DatabaseBindingAuthority, catalog nativeApplicationWorkloadReader, candidate vaultgrant.NativeWorkloadCandidate,
	cfg vaultprojection.Config, pin vaultprojection.WorkloadSlotConfig,
	images deploymentrender.ImageSource,
) (*vaultprojection.WorkloadSlot, error) {
	job, targetID := c.Job, candidate.JobTargetID
	if ctx.Err() != nil || job == nil || targetID != "native-jobs" || !jwsv1.ValidJTI(job.PodCreatorUID) {
		return nil, vaultprojection.ErrProjectionUnavailable
	}
	targets, err := vaultgrant.NewJobTargetClient(runtime, cfg.InstallationID, cfg.ProfileDigest, targetID)
	if err != nil {
		return nil, err
	}
	target, err := targets.ReadJobTarget(ctx, pin.Address)
	if err != nil {
		return nil, err
	}
	federation := target.GetLiveWorkloadIdentity()
	if federation.GetClusterId() != pin.ClusterID || federation.GetAudience() != pin.VaultAudience ||
		federation.GetServiceAccountId() != pin.ServiceAccountID || federation.GetClientId() != pin.ClientID {
		return nil, vaultprojection.ErrProjectionUnavailable
	}
	pin.OwnerID, pin.TargetID, pin.ControllerID = targetID, targetID, job.ControllerID
	scope := jobledger.Scope{InstallationID: cfg.InstallationID, OwnerID: pin.OwnerID, TargetID: pin.TargetID, Address: pin.Address}
	identity := kubeobserve.ProfileIdentityQuery{ClusterID: pin.ClusterID, AccountID: pin.Address.AccountID,
		ApplicationID: pin.Address.ApplicationID, NamespaceUID: kubeobserve.UID(pin.NamespaceUID), ServiceAccountUID: kubeobserve.UID(pin.ServiceAccountUID)}
	checkedIdentity := nativeJobACLIdentity{catalog: catalog, candidate: candidate, identity: identity}
	bound := installedJobDefinitionTarget{targets: targets, federation: federation,
		address: pin.Address, controller: job.ControllerID, home: job.ControllerHomeAccountID}
	definitions, err := controllertarget.NewJobAuthority(controllertarget.JobAuthorityConfig{Scope: scope,
		ControllerID: job.ControllerID, ControllerHomeAccountID: job.ControllerHomeAccountID, InitialJobComponent: pin.ComponentID,
		ClusterID: pin.ClusterID, NamespaceUID: pin.NamespaceUID, Targets: bound})
	if err != nil {
		return nil, err
	}
	render := deploymentrender.JobRendererConfig{Scope: scope, ComponentID: pin.ComponentID, ControllerID: job.ControllerID,
		ClusterID: pin.ClusterID, NamespaceUID: pin.NamespaceUID, ServiceAccountUID: pin.ServiceAccountUID, PodCreator: kubeobserve.NativeJobPodCreator,
		PodCreatorUID: job.PodCreatorUID, CarrierImage: c.Render.CarrierImage, RuntimeClassName: c.Render.RuntimeClassName,
		RunAsUser: int64(c.Render.RunAsUser), RunAsGroup: int64(c.Render.RunAsGroup),
		Labels: map[string]string{assignmentWorkloadEnvironmentLabel: pin.Address.EnvironmentID}, ImageSource: images}
	return vaultprojection.NewManagedJobACLSlot(cfg, pin, bindings, definitions, checkedIdentity, render, c.SubjectTokenAudience, database)
}

type nativeJobACLIdentity struct {
	catalog   nativeApplicationWorkloadReader
	candidate vaultgrant.NativeWorkloadCandidate
	identity  kubeobserve.ProfileIdentityQuery
}

func (r nativeJobACLIdentity) Check(ctx context.Context, identity kubeobserve.ProfileIdentityQuery) error {
	if identity != r.identity {
		return kubeobserve.ErrProfileIdentityMismatch
	}
	app := vaultgrant.NativeWorkloadApplication{AccountID: identity.AccountID, ProjectID: r.candidate.Identity.ProjectID,
		ApplicationID: identity.ApplicationID}
	page, err := r.catalog.ReadApplicationWorkloads(ctx, app)
	if err != nil || ctx.Err() != nil || slices.Contains(page.UnavailableApplications, app) {
		return vaultprojection.ErrProjectionUnavailable
	}
	if !slices.Contains(page.Candidates, r.candidate) {
		return kubeobserve.ErrProfileIdentityMismatch
	}
	return nil
}

func (c *vaultProjectionOwnerConfig) discoverNativeWorkloads(ctx context.Context, catalog nativeWorkloadInventoryReader,
) (nativeWorkloadScan, error) {
	scan, err := scanNativeWorkloads(ctx, catalog, c.NativeWorkloads.ClusterID, c.Vault.SubjectEntityIDs)
	if err != nil {
		return nativeWorkloadScan{}, err
	}
	history, current, retired, err := loadNativeWorkloadKeyHistory(ctx, catalog, scan, c.Vault.SubjectEntityIDs)
	if err != nil {
		return nativeWorkloadScan{}, err
	}
	c.nativeKeyHistory = history
	c.Vault.workloadClients, c.Vault.retiredWorkloadClients = current, retired
	return scan, nil
}

type nativeWorkloadCatalogReader interface {
	ReadNativeWorkloads(context.Context, string) (vaultgrant.NativeWorkloadPage, error)
}

type nativeWorkloadMembership struct {
	cursor     string
	candidates []vaultgrant.NativeWorkloadCandidate
}

type nativeWorkloadScan struct {
	candidates  []vaultgrant.NativeWorkloadCandidate
	clients     map[string]string
	memberships map[string]nativeWorkloadMembership
}

// Every application's environments come from one Project page. Reject a
// split incarnation before opening a reconciler for any subject.
func scanNativeWorkloads(ctx context.Context, catalog nativeWorkloadCatalogReader, cluster string, actors map[string]string,
) (nativeWorkloadScan, error) {
	scan := nativeWorkloadScan{clients: make(map[string]string), memberships: make(map[string]nativeWorkloadMembership)}
	apps := make(map[string]vaultgrant.RuntimeBindingIdentity)
	unavailable := make(map[vaultgrant.NativeWorkloadApplication]bool)
	for after := ""; ; {
		page, err := catalog.ReadNativeWorkloads(ctx, after)
		if err != nil || ctx.Err() != nil {
			return nativeWorkloadScan{}, vaultprojection.ErrNativeWorkloadCandidatesUnavailable
		}
		for _, app := range page.UnavailableApplications {
			unavailable[app] = true
		}
		for _, candidate := range page.Candidates {
			identity := candidate.Identity
			prior, exists := apps[identity.SubjectID]
			if identity.ClusterID != cluster || actors[identity.SubjectID] != "" ||
				(exists && (prior.AccountID != identity.AccountID || prior.ProjectID != identity.ProjectID ||
					prior.ApplicationID != identity.ApplicationID || prior.ClientID != identity.ClientID ||
					prior.NamespaceUID != identity.NamespaceUID || prior.ServiceAccountUID != identity.ServiceAccountUID ||
					prior.ProfileID != identity.ProfileID || prior.ProfileDigest != identity.ProfileDigest)) {
				return nativeWorkloadScan{}, vaultprojection.ErrProjectionUnavailable
			}
			membership := scan.memberships[identity.SubjectID]
			if exists && membership.cursor != after {
				return nativeWorkloadScan{}, vaultprojection.ErrProjectionUnavailable
			}
			membership.cursor = after
			membership.candidates = append(membership.candidates, candidate)
			scan.memberships[identity.SubjectID] = membership
			apps[identity.SubjectID] = identity
			scan.clients[identity.SubjectID] = identity.ClientID
			scan.candidates = append(scan.candidates, candidate)
		}
		if page.NextProjectID == "" {
			scan.candidates = slices.DeleteFunc(scan.candidates, func(candidate vaultgrant.NativeWorkloadCandidate) bool {
				identity := candidate.Identity
				app := vaultgrant.NativeWorkloadApplication{
					AccountID: identity.AccountID, ProjectID: identity.ProjectID, ApplicationID: identity.ApplicationID,
				}
				if !unavailable[app] {
					return false
				}
				delete(scan.clients, identity.SubjectID)
				delete(scan.memberships, identity.SubjectID)
				return true
			})
			return scan, nil
		}
		if page.NextProjectID <= after {
			return nativeWorkloadScan{}, vaultprojection.ErrProjectionUnavailable
		}
		after = page.NextProjectID
	}
}

func (m nativeWorkloadMembership) verify(ctx context.Context, reader nativeWorkloadCatalogReader, subject string) error {
	if len(m.candidates) == 0 {
		return vaultprojection.ErrProjectionUnavailable
	}
	page, err := reader.ReadNativeWorkloads(ctx, m.cursor)
	if err != nil || ctx.Err() != nil {
		return vaultprojection.ErrProjectionUnavailable
	}
	identity := m.candidates[0].Identity
	app := vaultgrant.NativeWorkloadApplication{
		AccountID: identity.AccountID, ProjectID: identity.ProjectID, ApplicationID: identity.ApplicationID,
	}
	if slices.Contains(page.UnavailableApplications, app) {
		return vaultprojection.ErrProjectionUnavailable
	}
	actual := slices.DeleteFunc(page.Candidates, func(candidate vaultgrant.NativeWorkloadCandidate) bool {
		return candidate.Identity.SubjectID != subject
	})
	if !slices.Equal(m.candidates, actual) {
		return vaultprojection.ErrProjectionUnavailable
	}
	return nil
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"fmt"

	"github.com/PRO-Robotech/iori/internal/apigrpc"
	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/registry"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

type PlatformConfig struct {
	WAL        WALConfig       `json:"wal"`
	Registry   RegistryConfig  `json:"registry"`
	Evidence   EvidenceConfig  `json:"evidence"`
	References ReferenceConfig `json:"references"`
	Vault      VaultConfig     `json:"vault"`
	Placement  PlacementConfig `json:"placement"`
}

type ReadOwner struct {
	Origin  string `json:"origin"`
	PeerURI string `json:"peerUri"`
	TLS     MTLS   `json:"tls"`
}

type WALConfig struct {
	Owner   ReadOwner            `json:"owner"`
	Timeout Duration             `json:"timeout"`
	Profile walauthority.Profile `json:"profile,omitempty"`
}

type ReferenceConfig struct {
	Routes    ReferenceCatalog `json:"routes"`
	Databases ReferenceCatalog `json:"databases"`
}

type ReferenceCatalog struct {
	Owner        *ReadOwner `json:"owner,omitempty"`
	Timeout      Duration   `json:"timeout,omitempty"`
	EmptyCatalog bool       `json:"emptyCatalog,omitempty"`
}

type ReferenceOwner struct {
	Owner   ReadOwner `json:"owner"`
	Timeout Duration  `json:"timeout"`
}

func (c Config) loadReferenceOwners() (*apiruntime.ReferenceOwners, error) {
	references := c.Platform.References
	routes, err := references.Routes.load()
	if err != nil {
		return nil, fmt.Errorf("load route metadata catalog: %w", err)
	}
	databases, err := references.Databases.load()
	if err != nil {
		return nil, fmt.Errorf("load database metadata catalog: %w", err)
	}
	return &apiruntime.ReferenceOwners{
		InstallationID: c.InstallationID,
		Routes:         routes, EmptyRoutes: references.Routes.EmptyCatalog,
		Databases: databases, EmptyDatabases: references.Databases.EmptyCatalog,
	}, nil
}

func (c ReferenceCatalog) load() (ownerhttp.Config, error) {
	if c.EmptyCatalog {
		if c.Owner != nil || c.Timeout != 0 {
			return ownerhttp.Config{}, errors.New("an empty reference catalog cannot configure an owner or timeout")
		}
		return ownerhttp.Config{}, nil
	}
	if c.Owner == nil {
		return ownerhttp.Config{}, errors.New("a reference catalog requires an owner or emptyCatalog")
	}
	return (ReferenceOwner{Owner: *c.Owner, Timeout: c.Timeout}).load()
}

func (o ReferenceOwner) load() (ownerhttp.Config, error) {
	trust, err := o.Owner.TLS.Load()
	if err != nil {
		return ownerhttp.Config{}, err
	}
	return ownerhttp.Config{Origin: o.Owner.Origin, PeerURI: o.Owner.PeerURI,
		ClientCertificate: trust.Certificates[0], RootCAs: trust.RootCAs, Timeout: o.Timeout.Value()}, nil
}

type RegistryConfig struct {
	Timeout             Duration                   `json:"timeout"`
	Registries          map[string]RegistryOwner   `json:"registries"`
	Profiles            map[string]PlatformProfile `json:"profiles"`
	DefaultProfileID    string                     `json:"defaultProfileId"`
	EnvironmentProfiles []EnvironmentProfile       `json:"environmentProfiles"`
}

type RegistryOwner struct {
	ID       string `json:"id"`
	Endpoint string `json:"endpoint"`
	PeerURI  string `json:"peerUri"`
	TLS      MTLS   `json:"tls"`
}

type PlatformProfile struct {
	Platforms          []string            `json:"platforms"`
	TrustedBuild       *TrustedBuildPolicy `json:"trustedBuild,omitempty"`
	TrustedBuildDigest string              `json:"trustedBuildDigest,omitempty"`
}

type TrustedBuildPolicy struct {
	ID       string `json:"id"`
	Revision string `json:"revision"`
}

type EnvironmentProfile struct {
	AccountID     string `json:"accountId"`
	ProjectID     string `json:"projectId"`
	ApplicationID string `json:"applicationId"`
	EnvironmentID string `json:"environmentId"`
	ProfileID     string `json:"profileId"`
}

type EvidenceConfig struct {
	Owners                  map[string]ReadOwner                 `json:"owners"`
	Targets                 []EvidenceTarget                     `json:"targets"`
	Timeout                 Duration                             `json:"timeout"`
	ParallelOwners          int                                  `json:"parallelOwners"`
	KubernetesReadback      []kubernetesStatusReadbackConfig     `json:"kubernetesReadback,omitempty"`
	InitialWorkloadReadback *initialWorkloadStatusReadbackConfig `json:"initialWorkloadReadback,omitempty"`
	NativeJobOutcome        *Database                            `json:"nativeJobOutcome,omitempty"`
}

type PlacementConfig struct {
	Owner           ReadOwner                       `json:"owner"`
	Timeout         Duration                        `json:"timeout"`
	Fixed           *FixedPlacementConfig           `json:"fixed,omitempty"`
	InitialWorkload *InitialWorkloadPlacementConfig `json:"initialWorkload,omitempty"`
}

type EvidenceTarget struct {
	Kind              string `json:"kind"`
	TargetID          string `json:"targetId"`
	OwnerID           string `json:"ownerId"`
	RetirementOwnerID string `json:"retirementOwnerId,omitempty"`
}

// LoadWAL constructs the independent WAL authority for this installation.
func (c Config) LoadWAL() (*walauthority.Client, error) {
	return c.Platform.WAL.load(c.InstallationID)
}

func (w WALConfig) load(installationID string) (*walauthority.Client, error) {
	trust, err := w.Owner.TLS.Load()
	if err != nil {
		return nil, fmt.Errorf("load WAL authority TLS: %w", err)
	}
	return walauthority.New(walauthority.Config{
		InstallationID: installationID, Profile: w.Profile, Origin: w.Owner.Origin, PeerURI: w.Owner.PeerURI,
		ClientCertificate: trust.Certificates[0], RootCAs: trust.RootCAs, Timeout: w.Timeout.Value(),
	})
}

// LoadRegistry builds the metadata client with the installed environment profiles.
func (c Config) LoadRegistry() (*registry.Client, error) {
	r := c.Platform.Registry
	config := registry.Config{
		InstallationID: c.InstallationID, Timeout: r.Timeout.Value(), DefaultProfileID: r.DefaultProfileID,
		Registries:          make(map[string]registry.RegistryConfig, len(r.Registries)),
		Profiles:            make(map[string]registry.PlatformProfile, len(r.Profiles)),
		EnvironmentProfiles: make(map[store.Address]string, len(r.EnvironmentProfiles)),
	}
	for host, owner := range r.Registries {
		if !ownerhttp.ValidPeerURI(owner.PeerURI) {
			return nil, errors.New("registry owner requires a canonical peerUri")
		}
		trust, err := owner.TLS.Load()
		if err != nil {
			return nil, fmt.Errorf("load registry owner TLS: %w", err)
		}
		config.Registries[host] = registry.RegistryConfig{ID: owner.ID, Endpoint: owner.Endpoint, PeerURI: owner.PeerURI, TLSConfig: trust}
	}
	for id, profile := range r.Profiles {
		configured := registry.PlatformProfile{Platforms: profile.Platforms, TrustedBuildDigest: profile.TrustedBuildDigest}
		if profile.TrustedBuild != nil {
			policy := registry.TrustedBuildPolicy(*profile.TrustedBuild)
			configured.TrustedBuild = &policy
		}
		config.Profiles[id] = configured
	}
	for _, env := range r.EnvironmentProfiles {
		address := store.Address{AccountID: env.AccountID, ProjectID: env.ProjectID,
			ApplicationID: env.ApplicationID, EnvironmentID: env.EnvironmentID}
		if _, exists := config.EnvironmentProfiles[address]; exists {
			return nil, fmt.Errorf("registry profiles contain a duplicate environment address")
		}
		config.EnvironmentProfiles[address] = env.ProfileID
	}
	return registry.New(config)
}

// LoadEffectAuthorities pins placement and planning separately from the
// catalogue of owners that attest individual effects.
func (c Config) LoadEffectAuthorities(ctx context.Context, controllers apigrpc.ControllerProfileReader, controllerClients map[string]string) (*effectreadback.Client, *effectreadback.AssignmentPlanner, error) {
	e := c.Platform.Evidence
	p := c.Platform.Placement
	if (p.Fixed != nil || p.InitialWorkload != nil) && p.Owner != (ReadOwner{}) {
		return nil, nil, errors.New("configure exactly one placement authority")
	}
	if p.InitialWorkload != nil && p.InitialWorkload.JobTargetID != "" &&
		!c.Runtime.AssignmentProof.hasDedicatedJobProof(p.InitialWorkload.JobTargetID) {
		return nil, nil, errors.New("installation Job placement requires dedicated proof keys for the exact Job fence")
	}
	config := effectreadback.Config{
		InstallationID: c.InstallationID, Timeout: e.Timeout.Value(), ParallelOwners: e.ParallelOwners,
		Owners:  make([]effectreadback.OwnerConfig, 0, len(e.Owners)),
		Targets: make([]effectreadback.TargetBinding, 0, len(e.Targets)),
	}
	for id, owner := range e.Owners {
		trust, err := owner.TLS.Load()
		if err != nil {
			return nil, nil, fmt.Errorf("load effect owner TLS: %w", err)
		}
		config.Owners = append(config.Owners, effectreadback.OwnerConfig{
			ID: id, Origin: owner.Origin, PeerURI: owner.PeerURI,
			ClientCertificate: trust.Certificates[0], RootCAs: trust.RootCAs,
		})
	}
	proofTargets := make(map[store.FenceTarget]struct{})
	for _, key := range c.Runtime.AssignmentProof.Keys {
		for _, scope := range key.Scopes {
			proofTargets[store.FenceTarget{Kind: scope.Kind, TargetID: scope.TargetID}] = struct{}{}
		}
	}
	catalogue := make([]store.FenceTarget, 0, len(e.Targets))
	for _, entry := range e.Targets {
		target := store.FenceTarget{Kind: entry.Kind, TargetID: entry.TargetID}
		config.Targets = append(config.Targets, effectreadback.TargetBinding{
			Target: target, OwnerID: entry.OwnerID,
		})
		if entry.RetirementOwnerID != "" {
			config.RetirementTargets = append(config.RetirementTargets, effectreadback.TargetBinding{
				Target: target, OwnerID: entry.RetirementOwnerID,
			})
		}
		if _, hasProof := proofTargets[target]; hasProof {
			catalogue = append(catalogue, target)
		}
	}
	if e.NativeJobOutcome != nil {
		if p.InitialWorkload == nil || p.InitialWorkload.JobTargetID != "native-jobs" || p.Fixed != nil {
			return nil, nil, errors.New("native Job outcome readback requires the installed Job placement")
		}
		catalogue = append(catalogue, store.FenceTarget{Kind: "jobs", TargetID: "native-jobs"})
	}
	resolver, planner, err := p.openAuthorities(ctx, c.InstallationID, catalogue, e.Owners, controllers, controllerClients)
	if err != nil {
		return nil, nil, err
	}
	if e.NativeJobOutcome != nil {
		config.NativeJobOutcome, err = c.loadNativeJobOutcome(ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("load native Job evidence: %w", err)
		}
	}
	reader, err := effectreadback.New(config, resolver)
	if err != nil {
		if config.NativeJobOutcome != nil {
			config.NativeJobOutcome.Reader.Close()
		}
		return nil, nil, err
	}
	return reader, planner, nil
}

func (p AssignmentProof) hasDedicatedJobProof(targetID string) bool {
	want := FenceScope{Kind: "jobs", TargetID: targetID, Mechanism: jobledger.FenceMechanism}
	var found bool
	for _, key := range p.Keys {
		for _, scope := range key.Scopes {
			if scope.Kind != want.Kind || scope.TargetID != want.TargetID {
				continue
			}
			if scope != want || len(key.Scopes) != 1 {
				return false
			}
			for _, other := range p.Keys {
				if other.PublicKey == key.PublicKey && (len(other.Scopes) != 1 || other.Scopes[0] != want) {
					return false
				}
			}
			found = true
		}
	}
	return found
}

func (p PlacementConfig) openAuthorities(ctx context.Context, installation string, catalogue []store.FenceTarget,
	effectOwners map[string]ReadOwner, controllers apigrpc.ControllerProfileReader,
	controllerClients map[string]string) (*effectreadback.PlacementClient, *effectreadback.AssignmentPlanner, error) {
	var initial *effectreadback.InitialWorkloadPlacement
	if p.InitialWorkload != nil {
		var err error
		initial, err = p.InitialWorkload.load(ctx, controllers, controllerClients)
		if err != nil {
			return nil, nil, err
		}
	}
	if p.Fixed != nil {
		return p.Fixed.open(ctx, installation, p.Timeout.Value(), catalogue, initial)
	}
	if initial != nil {
		return effectreadback.NewLocalPlacement(ctx, effectreadback.LocalPlacementConfig{
			InstallationID: installation, Timeout: p.Timeout.Value(), Catalogue: catalogue, InitialWorkload: initial,
		}, nil)
	}
	for _, owner := range effectOwners {
		if owner.PeerURI == p.Owner.PeerURI {
			return nil, nil, errors.New("placement and effect read-back require distinct owner identities")
		}
	}
	placementTLS, err := p.Owner.TLS.Load()
	if err != nil {
		return nil, nil, fmt.Errorf("load placement owner TLS: %w", err)
	}
	placement := ownerhttp.Config{
		Origin: p.Owner.Origin, PeerURI: p.Owner.PeerURI, Timeout: p.Timeout.Value(),
		ClientCertificate: placementTLS.Certificates[0], RootCAs: placementTLS.RootCAs,
	}
	resolver, err := effectreadback.NewPlacement(installation, placement)
	if err != nil {
		return nil, nil, fmt.Errorf("configure placement owner: %w", err)
	}
	planner, err := effectreadback.NewAssignmentPlanner(installation, placement, catalogue)
	if err != nil {
		return nil, nil, fmt.Errorf("configure assignment planner: %w", err)
	}
	return resolver, planner, nil
}

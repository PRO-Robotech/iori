// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/scopedplan"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadplans"
)

type workloadPlanOwnerConfiguration struct {
	Version                int                                      `json:"version"`
	InstallationID         string                                   `json:"installationId"`
	Timeout                Duration                                 `json:"timeout"`
	Reader                 ControllerListener                       `json:"reader"`
	Publisher              ControllerListener                       `json:"publisher"`
	Readers                []effectreadback.WorkloadPlanPeer        `json:"readers"`
	ProfileProposalReaders []profileProposalReaderConfig            `json:"profileProposalReaders,omitempty"`
	Provisioners           []effectreadback.WorkloadPlanPeer        `json:"provisioners"`
	FenceOwners            map[string]ReadOwner                     `json:"fenceOwners"`
	DirectMaterials        map[string]workloadPlanMaterialAuthority `json:"directMaterials,omitempty"`
	ProtectedJob           *protectedJobPlanOwnerConfiguration      `json:"protectedJob,omitempty"`
	ScopedObservation      *scopedWorkloadPlanConfig                `json:"scopedObservation,omitempty"`
	Database               Database                                 `json:"database"`
	WAL                    WALConfig                                `json:"wal"`
}

type profileProposalReaderConfig struct {
	PeerURI       string `json:"peerUri"`
	PeerKeySHA256 string `json:"peerKeySha256"`
	AccountID     string `json:"accountId"`
	ProjectID     string `json:"projectId"`
	ApplicationID string `json:"applicationId"`
	EnvironmentID string `json:"environmentId"`
	TargetID      string `json:"targetId"`
	ComponentID   string `json:"componentId"`
	ProfileID     string `json:"profileId"`
}

// OpenWorkloadPlanOwner prepares the external authority for immutable plans.
// The database and protected effect-fence owners are installed independently.
func OpenWorkloadPlanOwner(ctx context.Context, path string) (reader, publisher *http.Server, release func(), err error) {
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return nil, nil, nil, errors.New("could not read trusted workload plan owner configuration")
	}
	defer clear(raw)
	var cfg workloadPlanOwnerConfiguration
	if err := decodeStrictJSON(raw, &cfg, "workload plan owner configuration"); err != nil {
		return nil, nil, nil, err
	}
	budget := cfg.Timeout.Value()
	if cfg.Version != 1 || budget <= 0 || budget > 3*time.Second || cfg.Reader.Address == cfg.Publisher.Address {
		return nil, nil, nil, errors.New("workload plan owner requires version 1, separate listeners and a timeout up to 3s")
	}
	reader, err = ownerListener(cfg.Reader, "workload plan reader", budget)
	if err != nil {
		return nil, nil, nil, err
	}
	publisher, err = ownerListener(cfg.Publisher, "workload plan provisioner", budget)
	if err != nil {
		return nil, nil, nil, err
	}
	if cfg.ProtectedJob != nil {
		if cfg.ScopedObservation != nil || len(cfg.Readers)+len(cfg.Provisioners)+len(cfg.FenceOwners)+len(cfg.DirectMaterials)+len(cfg.ProfileProposalReaders) != 0 {
			return nil, nil, nil, errors.New("protected Job plan owner requires dedicated listeners and database credentials")
		}
		cleanup, err := cfg.openProtectedJob(ctx, reader, publisher)
		if err != nil {
			return nil, nil, nil, err
		}
		return reader, publisher, cleanup, nil
	}
	proposals, err := cfg.loadProfileProposalReaders()
	if err != nil {
		return nil, nil, nil, err
	}
	fences, err := cfg.loadFenceOwners(budget, proposals)
	if err != nil {
		return nil, nil, nil, err
	}
	directMaterials, err := cfg.loadDirectMaterials(budget)
	if err != nil {
		return nil, nil, nil, err
	}
	database, err := cfg.Database.Load()
	if err != nil {
		return nil, nil, nil, err
	}
	wal, err := cfg.WAL.load(cfg.InstallationID)
	if err != nil {
		return nil, nil, nil, err
	}
	startup, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	plans, err := workloadplans.OpenPostgresStore(startup, database, wal)
	if err != nil {
		return nil, nil, nil, err
	}
	reader.Handler, publisher.Handler, err = effectreadback.NewWorkloadPlanOwner(effectreadback.WorkloadPlanOwnerConfig{
		InstallationID: cfg.InstallationID, Timeout: budget, Readers: cfg.Readers, Provisioners: cfg.Provisioners, Fences: fences, DirectMaterials: directMaterials,
		ProfileProposalReaders: proposals,
	}, plans)
	if err != nil {
		plans.Close()
		return nil, nil, nil, err
	}
	if profile := cfg.ScopedObservation; profile != nil {
		scoped, err := cfg.openScopedPlanOwner(reader, publisher, plans, directMaterials[profile.Target.WorkloadTargetID], budget)
		if err != nil {
			plans.Close()
			return nil, nil, nil, err
		}
		ordinary := reader.Handler
		reader.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == scopedplan.Path || r.URL.Path == scopedplan.ProjectionMetadataPath {
				scoped.ServeHTTP(w, r)
				return
			}
			ordinary.ServeHTTP(w, r)
		})
	}
	return reader, publisher, plans.Close, nil
}

func (cfg workloadPlanOwnerConfiguration) loadProfileProposalReaders() ([]effectreadback.WorkloadPlanProfileProposalReader, error) {
	if len(cfg.ProfileProposalReaders) == 0 {
		return nil, nil
	}
	profile := cfg.ScopedObservation
	if len(cfg.ProfileProposalReaders) != 1 || profile == nil || profile.ProjectionMetadata == nil {
		return nil, errors.New("workload profile proposal requires one dedicated reader for the signed Projection Metadata route")
	}
	proposal, target := cfg.ProfileProposalReaders[0], profile.Target
	fence := cfg.FenceOwners[proposal.TargetID]
	signed := profile.ProjectionMetadata.Effect
	if proposal.AccountID != target.AccountID || proposal.ProjectID != target.ProjectID ||
		proposal.ApplicationID != target.ApplicationID || proposal.EnvironmentID != target.EnvironmentID ||
		proposal.TargetID != target.WorkloadTargetID || proposal.ComponentID != target.ComponentID ||
		cfg.DirectMaterials[proposal.TargetID].ProtectedOwnerOrigin == "" || !exactHTTPSOrigin(fence.Origin) ||
		fence.Origin != signed.Origin || fence.PeerURI != signed.PeerURI {
		return nil, errors.New("workload profile proposal must match the exact signed Projection Metadata scope and native Effect owner")
	}
	key, err := ownerFingerprint(proposal.PeerKeySHA256)
	if err != nil || key == ([sha256.Size]byte{}) || !ownerhttp.ValidPeerURI(proposal.PeerURI) {
		return nil, errors.New("workload profile proposal requires a dedicated reader URI and key pin")
	}
	return []effectreadback.WorkloadPlanProfileProposalReader{{
		PeerURI: proposal.PeerURI, PeerKeySHA256: key,
		AccountID: proposal.AccountID, ProjectID: proposal.ProjectID, ApplicationID: proposal.ApplicationID, EnvironmentID: proposal.EnvironmentID,
		TargetID: proposal.TargetID, ComponentID: proposal.ComponentID, ProfileID: proposal.ProfileID,
	}}, nil
}

func (cfg workloadPlanOwnerConfiguration) loadFenceOwners(budget time.Duration, proposals []effectreadback.WorkloadPlanProfileProposalReader) (map[string]effectreadback.WorkloadFenceReader, error) {
	var reserved []string
	for _, peer := range cfg.Readers {
		reserved = append(reserved, peer.PeerURI)
	}
	for _, peer := range cfg.Provisioners {
		reserved = append(reserved, peer.PeerURI)
	}
	for _, peer := range proposals {
		reserved = append(reserved, peer.PeerURI)
	}
	fences := make(map[string]effectreadback.WorkloadFenceReader, len(cfg.FenceOwners))
	for target, installed := range cfg.FenceOwners {
		client, err := loadWorkloadOwnerTransport(installed, budget, reserved...)
		if err != nil {
			return nil, err
		}
		key := sha256.Sum256(client.ClientCertificate.Leaf.RawSubjectPublicKeyInfo)
		if slices.ContainsFunc(proposals, func(peer effectreadback.WorkloadPlanProfileProposalReader) bool { return key == peer.PeerKeySHA256 }) {
			return nil, errors.New("workload profile proposal and Effect reader require separate keys")
		}
		if len(proposals) != 0 && target == proposals[0].TargetID {
			signedRoots, err := LoadRoots(cfg.ScopedObservation.ProjectionMetadata.Effect.TLS.CAFile)
			if err != nil || !client.RootCAs.Equal(signedRoots) {
				return nil, errors.New("workload profile proposal and signed Effect reader require the same server trust")
			}
		}
		fence, err := effectreadback.NewWorkloadFenceClient(effectreadback.WorkloadPlanConfig{
			InstallationID: cfg.InstallationID, Target: store.FenceTarget{Kind: "workloads", TargetID: target}, Owner: client,
		})
		if err != nil {
			return nil, err
		}
		fences[target] = fence
	}
	return fences, nil
}

func loadWorkloadOwnerTransport(owner ReadOwner, budget time.Duration, reserved ...string) (ownerhttp.Config, error) {
	trust, err := owner.TLS.Load()
	if err != nil {
		return ownerhttp.Config{}, errors.New("cannot load workload owner client TLS")
	}
	certificate := trust.Certificates[0]
	if certificate.Leaf == nil || len(certificate.Leaf.URIs) != 1 || !ownerhttp.ValidPeerURI(owner.PeerURI) {
		return ownerhttp.Config{}, errors.New("workload owner client requires an exact SPIFFE identity")
	}
	client := certificate.Leaf.URIs[0].String()
	if !ownerhttp.ValidPeerURI(client) || !ownerhttp.MatchesPeerURI(certificate.Leaf, client) || slices.Contains(reserved, client) {
		return ownerhttp.Config{}, errors.New("workload owner client requires a separate identity")
	}
	return ownerhttp.Config{Origin: owner.Origin, PeerURI: owner.PeerURI,
		ClientCertificate: certificate, RootCAs: trust.RootCAs, Timeout: budget}, nil
}

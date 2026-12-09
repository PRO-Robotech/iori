// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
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
	"github.com/PRO-Robotech/iori/internal/scopedplan"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/vaultpath"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

type vaultWorkloadRemoteScope struct {
	Slot    string                         `json:"slot"`
	Opening scopedObservationOpeningConfig `json:"opening"`
	Plan    scopedRemotePlan               `json:"plan"`
}

type scopedRemotePlan struct {
	Owner  ReadOwner        `json:"owner"`
	Layout scopedPlanLayout `json:"layout"`
}

// ScopedDeploymentAfterPlanReadback checks the remaining installed owners
// using the verified native Plan and its two physical fence observations.
// The caller supplies outcomes for the remaining steps only.
type ScopedDeploymentAfterPlanReadback func(context.Context, workloadobservation.VerifiedGuardOpenings, []string,
	workloadgrant.Request, string, *scopedplan.Readback,
) (*workloadfederation.DeliveryApproval, []workloadobservation.ObservationOutcome, error)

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
	reservedPeers []string, identities []vaultRouteIdentity, proofs *workloadgrant.Verifier, readback ScopedDeploymentAfterPlanReadback,
) (vaultpath.ScopedWorkloadProjectionReader, error) {
	installed := cfg.ScopedObservation
	controller := cfg.Observation.Controller
	if installed == nil || readback == nil || proofs == nil || !validMaterialPath(controller.BearerFile) ||
		controller.PrivateAudience == cfg.Kaname.Audience || controller.BearerFile == cfg.Observation.Kubernetes.TokenFile ||
		controller.BearerFile == cfg.Observation.Material.Kubernetes.ReadTokenFile {
		return nil, errors.New("remote scoped Guard requires a separate private API credential")
	}
	origin, err := ioriclient.NormalizeOrigin(controller.Connection.Origin)
	if err != nil || origin != controller.Connection.Origin {
		return nil, errors.New("remote scoped Guard requires an exact private API origin")
	}
	planOrigin, err := ioriclient.NormalizeOrigin(installed.Plan.Owner.Origin)
	if err != nil || planOrigin != installed.Plan.Owner.Origin {
		return nil, errors.New("remote scoped Guard requires an exact Plan owner origin")
	}
	peers := append(slices.Clone(reservedPeers), controller.Connection.PeerURI, installed.Plan.Owner.PeerURI)
	transport, err := loadWorkloadOwnerTransport(controller.Connection, cfg.Timeout.Value(), peers...)
	if err != nil {
		return nil, err
	}
	planTLS, err := loadWorkloadOwnerTransport(installed.Plan.Owner, cfg.Timeout.Value(), peers...)
	if err != nil {
		return nil, err
	}
	transport.MinTLSVersion, planTLS.MinTLSVersion = tls.VersionTLS13, tls.VersionTLS13
	identities = append(slices.Clone(identities), vaultRouteIdentity{&transport.ClientCertificate, x509.ExtKeyUsageClientAuth},
		vaultRouteIdentity{&planTLS.ClientCertificate, x509.ExtKeyUsageClientAuth})
	if err := separateVaultRouteIdentities(peers, identities); err != nil {
		return nil, err
	}
	if !ownerhttp.MatchesPeerURI(transport.ClientCertificate.Leaf, installed.Opening.CoordinatorURI) {
		return nil, errors.New("remote scoped Guard certificate does not match the installed observation coordinator")
	}
	for _, peer := range []*ownerhttp.Config{&transport, &planTLS} {
		if key, ok := peer.ClientCertificate.Leaf.PublicKey.(ed25519.PublicKey); ok {
			encoded := base64.RawURLEncoding.EncodeToString(key)
			if cfg.Proof.Key.PublicKey == encoded || installed.Opening.PublicKey == encoded ||
				slices.ContainsFunc(installed.Opening.Steps, func(step scopedObservationStepConfig) bool { return step.PublicKey == encoded }) {
				return nil, errors.New("remote scoped Guard requires a TLS key separate from proof and receipt signing")
			}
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
	layout := workloadobservation.PlanOpeningLayout(installed.Plan.Layout)
	owners, ok := openings.PlanOpeningOwners(layout)
	if !ok {
		return nil, errors.New("remote scoped Guard requires its installed Plan bracket")
	}
	plan, err := scopedplan.NewClient(scopedplan.ClientConfig{
		Transport: planTLS, Layout: layout, OwnerURI: owners[1].Identity, Proofs: proofs, Openings: openings,
		Key: workloadfence.Key{InstallationID: cfg.InstallationID, OwnerID: cfg.Observation.WorkloadOwnerID,
			TargetID: route.TargetID, Address: route.Address},
	})
	if err != nil {
		return nil, err
	}
	observer, err := workloadfederation.NewRemoteScopedDeploymentGuardDriver(coordinator, openings,
		func(ctx context.Context, opening workloadobservation.VerifiedGuardOpenings, compacts []string, request workloadgrant.Request, proof string) (
			*workloadfederation.DeliveryApproval, []workloadobservation.ObservationOutcome, error,
		) {
			if int(layout.After) > len(compacts) {
				return nil, nil, workloadfederation.ErrApprovalUnavailable
			}
			planReadback, err := plan.Read(ctx, proof, workloadobservation.PlanOpeningSet{
				Before: compacts[layout.Before-1], Material: compacts[layout.Material-1], After: compacts[layout.After-1],
			})
			if err != nil || ctx.Err() != nil {
				return nil, nil, workloadfederation.ErrApprovalUnavailable
			}
			if planReadback == nil {
				return nil, nil, workloadfederation.ErrApprovalDenied
			}
			planOutcomes := slices.Clone(planReadback.Outcomes)
			approval, remaining, err := readback(ctx, opening, compacts, request, proof, planReadback)
			if err != nil {
				return nil, nil, err
			}
			return approval, append(planOutcomes, remaining...), nil
		})
	if err != nil {
		return nil, err
	}
	return workloadfederation.NewRemoteScopedWorkloadRouteObserver(guard, route, observer)
}

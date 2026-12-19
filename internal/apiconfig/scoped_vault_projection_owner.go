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
	"net/http"
	"slices"

	"github.com/PRO-Robotech/iori/internal/apigrpc"
	"github.com/PRO-Robotech/iori/internal/controllertransport"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/scopedeffect"
	"github.com/PRO-Robotech/iori/internal/scopedplan"
	"github.com/PRO-Robotech/iori/internal/scopedprofile"
	"github.com/PRO-Robotech/iori/internal/scopedprojection"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

type scopedVaultProjectionOwner struct {
	Slot               string                         `json:"slot"`
	GuardPeerURI       string                         `json:"guardPeerUri"`
	GuardPeerKeySHA256 string                         `json:"guardPeerKeySha256"`
	ClaimPeerURI       string                         `json:"claimPeerUri"`
	ClaimPeerKeySHA256 string                         `json:"claimPeerKeySha256"`
	Coordinator        ReadOwner                      `json:"coordinator"`
	PrivateAudience    string                         `json:"privateAudience"`
	BearerFile         string                         `json:"bearerFile"`
	Opening            scopedObservationOpeningConfig `json:"opening"`
	Receipt            scopedPlanReceiptConfig        `json:"receipt"`
	Proof              scopedGuardProofConfig         `json:"proof"`
	GuardKVMount       string                         `json:"guardKvMount,omitempty"`
	Plan               ReadOwner                      `json:"plan"`
	Profile            ReadOwner                      `json:"profile"`
	Effect             ReadOwner                      `json:"effect"`
}

type installedScopedVaultProjection struct {
	early, late scopedprojection.HandlerConfig
}

func (p *installedScopedVaultProjection) handler(reader *vaultprojection.Reader) (http.Handler, error) {
	early, late := p.early, p.late
	early.Native.Applied, late.Native.Applied = reader, reader
	return scopedprojection.NewDeploymentHandler(early, late)
}

func (c vaultProjectionOwnerConfig) loadScopedProjectionOwner(ctx context.Context, server *http.Server) (*installedScopedVaultProjection, error) {
	if c.Proof == nil {
		return nil, errors.New("scoped Vault projection requires an installed proof owner")
	}
	p := c.Proof.ScopedObservation
	if p == nil || len(c.Proof.Callers)+len(c.Proof.WorkloadCallers) != 0 || c.Proof.Audience != "" ||
		c.Proof.SigningKey != (VaultMetadataKey{}) || c.Authority != (ReadOwner{}) || len(c.Workloads) != 1 || c.Runtime == nil || c.Vault.OpenBao == nil ||
		(c.DatabaseOwner == nil) != (len(c.Vault.DatabaseKVMounts) == 0) {
		return nil, errors.New("scoped Vault projection requires one exclusive read-only Deployment proof owner")
	}
	w := c.Workloads[0]
	if w.Job != nil || w.Deployment == nil || !jwsv1.ValidID(w.Deployment.Controller.ID) || !jwsv1.ValidID(p.Slot) ||
		p.Proof.ProfileID != w.ProfileID || p.Proof.ProfileDigest != w.ProfileDigest || p.PrivateAudience == w.VaultAudience ||
		c.Vault.SubjectEntityIDs["service_account:"+w.ServiceAccountID] == "" || c.Vault.OpenBao.Issuer != w.FederationAudience || p.PrivateAudience == w.FederationAudience || p.PrivateAudience == p.Proof.Audience ||
		!c.Vault.OpenBao.AllowsAudience(w.VaultAudience) {
		return nil, errors.New("scoped Vault projection requires the exact installed Deployment, OpenBao role and workload identity")
	}
	pin := w.slotPin()
	pin.ControllerID = w.Deployment.Controller.ID
	scope := workloadobservation.ObservationOpeningScopePin{Address: pin.Address, ClusterID: pin.ClusterID,
		ControllerID: pin.ControllerID, WorkloadTargetID: pin.TargetID, ComponentID: pin.ComponentID}
	trust, openingKey, err := p.Opening.load(c.InstallationID, scope)
	if err != nil {
		return nil, err
	}
	openings, err := workloadobservation.NewObservationOpeningVerifier(trust, openingKey)
	if err != nil {
		return nil, err
	}
	layout, ok := openings.DeploymentOpeningLayout()
	if !ok || layout.Owners.Projection.Identity != p.Receipt.OwnerURI {
		return nil, errors.New("scoped Vault projection requires its exact Deployment graph and receipt owner")
	}
	proofKey, err := decodeProofKey(p.Proof.Key.PublicKey)
	if err != nil || openings.UsesSigningKey(proofKey) {
		return nil, errors.New("scoped Vault projection requires a separate delivery proof signing key")
	}
	vault := c.projectionConfig().Endpoint
	guard := vault
	if p.GuardKVMount != "" {
		guard.KVMount = p.GuardKVMount
	}
	proofs, err := workloadgrant.NewVerifier(workloadgrant.Config{
		InstallationID: c.InstallationID, ClusterID: pin.ClusterID, ProfileID: pin.ProfileID, ProfileDigest: pin.ProfileDigest,
		Audience: p.Proof.Audience, OAuthIssuer: pin.FederationAudience, VaultAudience: pin.VaultAudience, Endpoint: guard,
	}, vaultgrant.RoleKey{Issuer: p.Proof.Key.Issuer, KeyID: p.Proof.Key.KeyID, Key: proofKey})
	if err != nil {
		return nil, err
	}
	transports, guardPin, err := c.loadScopedProjectionTransports(server.TLSConfig, layout.Owners)
	if err != nil {
		return nil, err
	}
	signer, err := p.loadProjectionReceipt(layout, openings)
	if err != nil {
		return nil, err
	}
	credential, err := controllertransport.NewCredentialCandidateReader(pin.ControllerID, pin.Address.AccountID,
		p.PrivateAudience, effectTokenFile(p.BearerFile, false))
	if err != nil {
		return nil, err
	}
	if _, err := credential(ctx); err != nil {
		return nil, errors.New("could not load the scoped Vault projection private controller credential")
	}
	coordinator, err := apigrpc.NewObservationProjectionClient(apigrpc.ObservationOwnerClientConfig{
		Owner: transports.coordinator, Slot: p.Slot, Credential: credential,
	}, openings, p.Receipt.OwnerURI)
	if err != nil {
		return nil, err
	}
	bindings, err := vaultgrant.NewRuntimeBindingClient(transports.runtime)
	if err != nil {
		return nil, err
	}
	var database vaultprojection.DatabaseBindingAuthority
	if c.DatabaseOwner != nil {
		database, err = referencemeta.NewDatabaseWorkloadClient(referencemeta.DatabaseWorkloadConfig{
			InstallationID: c.InstallationID, Vault: vault, Mounts: c.Vault.DatabaseKVMounts, Owner: transports.database, EnvironmentScoped: true,
		})
		if err != nil {
			return nil, err
		}
	}
	key := workloadfence.Key{InstallationID: c.InstallationID, OwnerID: pin.OwnerID, TargetID: pin.TargetID, Address: pin.Address}
	fence, err := scopedeffect.NewClient(scopedeffect.ClientConfig{Transport: transports.effect, Key: key, OwnerURI: layout.Owners.Effect.Identity, Openings: openings})
	if err != nil {
		return nil, err
	}
	common := scopedprojection.HandlerConfig{Scope: scopedprojection.ScopeConfig{Key: key, OwnerURI: p.Receipt.OwnerURI,
		Vault: vault, Proofs: proofs, Openings: openings}, CallerURI: p.GuardPeerURI, CallerSPKI: guardPin,
		Native: vaultprojection.ScopedWorkloadConfig{Slot: pin, OwnerURI: p.Receipt.OwnerURI,
			Bindings: bindings, Database: database, Authority: coordinator}, Claims: coordinator, Signer: signer, Timeout: c.Timeout.Value()}
	var leaves [2]scopedprojection.HandlerConfig
	for i, leaf := range []workloadobservation.DeploymentProjectionOpeningLayout{layout.BeforeProjection, layout.AfterProjection} {
		config := common
		config.Scope.Layout = scopedprojection.LayoutForDeployment(leaf)
		before, err := transports.newProjectionWitnesses(config.Scope, layout.Owners, leaf.Before, fence)
		if err != nil {
			return nil, err
		}
		after, err := transports.newProjectionWitnesses(config.Scope, layout.Owners, leaf.After, fence)
		if err != nil {
			return nil, err
		}
		config.Before, config.After = before, after
		leaves[i] = config
	}
	server.Protocols = new(http.Protocols)
	server.Protocols.SetHTTP2(true)
	guardURI := p.GuardPeerURI
	server.TLSConfig.MinVersion = tls.VersionTLS13
	server.TLSConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 || !ownerhttp.MatchesPeerURI(state.PeerCertificates[0], guardURI) ||
			sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != guardPin {
			return errors.New("unrecognized scoped Vault projection Guard peer")
		}
		return nil
	}
	return &installedScopedVaultProjection{early: leaves[0], late: leaves[1]}, nil
}

func (p scopedVaultProjectionOwner) loadProjectionReceipt(layout workloadobservation.DeploymentOpeningLayout,
	openings *workloadobservation.ObservationOpeningVerifier,
) (*workloadobservation.OwnerReceiptSigner, error) {
	seed, err := readMaterial(p.Receipt.SeedFile, ed25519.SeedSize, true)
	defer clear(seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("scoped Vault projection requires a protected 32-byte receipt seed")
	}
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	signer, err := workloadobservation.NewOwnerReceiptSigner(layout.Owners.Projection, p.Receipt.KeyID, key)
	if err != nil || !openings.MatchesReceiptSigner(layout.BeforeProjection.Projection, signer) ||
		!openings.MatchesReceiptSigner(layout.AfterProjection.Projection, signer) {
		return nil, errors.New("scoped Vault projection receipt key must match both installed Projection steps")
	}
	return signer, nil
}

type scopedProjectionTransports struct {
	coordinator, plan, profile, effect, runtime, database ownerhttp.Config
}

func (c vaultProjectionOwnerConfig) loadScopedProjectionTransports(listener *tls.Config, owners workloadobservation.DeploymentOpeningOwners) (
	scopedProjectionTransports, [sha256.Size]byte, error,
) {
	p := c.Proof.ScopedObservation
	var result scopedProjectionTransports
	guardPin, guardErr := ownerFingerprint(p.GuardPeerKeySHA256)
	claimPin, claimErr := ownerFingerprint(p.ClaimPeerKeySHA256)
	if guardErr != nil || claimErr != nil || guardPin == ([sha256.Size]byte{}) || claimPin == ([sha256.Size]byte{}) || guardPin == claimPin {
		return result, guardPin, errors.New("scoped Vault projection requires separate Guard and Projection claim TLS pins")
	}
	// The loop below requires canonical HTTPS origins, including an implicit
	// default port, so equal origins identify the same configured listener.
	if c.Runtime.Origin == p.Coordinator.Origin {
		return result, guardPin, errors.New("scoped Vault projection requires separate Claim and runtime binding listener origins")
	}
	peers := []string{p.GuardPeerURI, p.Opening.CoordinatorURI, p.Opening.IssuerURI, c.WAL.Owner.PeerURI,
		owners.Effect.Identity, owners.Plan.Identity, owners.Profile.Identity, owners.Projection.Identity, owners.Pod.Identity}
	type upstream struct {
		address ReadOwner
		config  *ownerhttp.Config
	}
	upstreams := []upstream{
		{p.Coordinator, &result.coordinator}, {p.Plan, &result.plan}, {p.Profile, &result.profile},
		{p.Effect, &result.effect}, {*c.Runtime, &result.runtime},
	}
	if c.DatabaseOwner != nil {
		if c.DatabaseOwner.Origin == p.Coordinator.Origin || c.DatabaseOwner.Origin == c.Runtime.Origin {
			return result, guardPin, errors.New("scoped Vault projection requires an independent database binding owner")
		}
		upstreams = append(upstreams, upstream{*c.DatabaseOwner, &result.database})
	}
	privateFiles := []string{c.Proof.Listen.KeyFile, c.WAL.Owner.TLS.KeyFile, c.Database.DSNFile,
		p.Receipt.SeedFile, p.BearerFile}
	privateFiles = append(privateFiles, c.Vault.nativeCredentialFiles()...)
	for _, upstream := range upstreams {
		owner := upstream.address
		if !exactHTTPSOrigin(owner.Origin) || owner.Origin == c.Vault.Origin {
			return result, guardPin, errors.New("scoped Vault projection requires exact owner HTTPS origins separate from OpenBao")
		}
		privateFiles = append(privateFiles, owner.TLS.KeyFile)
		peers = append(peers, owner.PeerURI)
	}
	for i, file := range privateFiles {
		if !validMaterialPath(file) || slices.Contains(privateFiles[:i], file) {
			return result, guardPin, errors.New("scoped Vault projection requires distinct protected private credential files")
		}
	}
	wal, err := c.WAL.Owner.TLS.Load()
	if err != nil {
		return result, guardPin, err
	}
	identities := []vaultRouteIdentity{
		{&listener.Certificates[0], x509.ExtKeyUsageServerAuth}, {&wal.Certificates[0], x509.ExtKeyUsageClientAuth},
	}
	for _, upstream := range upstreams {
		transport, err := loadWorkloadOwnerTransport(upstream.address, c.Timeout.Value(), peers...)
		if err != nil {
			return result, guardPin, err
		}
		transport.MinTLSVersion = tls.VersionTLS13
		*upstream.config = transport
		identities = append(identities, vaultRouteIdentity{&upstream.config.ClientCertificate, x509.ExtKeyUsageClientAuth})
	}
	if err := separateVaultRouteIdentities(peers, identities); err != nil {
		return result, guardPin, err
	}
	claimLeaf := result.coordinator.ClientCertificate.Leaf
	if !ownerhttp.MatchesPeerURI(claimLeaf, p.ClaimPeerURI) || sha256.Sum256(claimLeaf.RawSubjectPublicKeyInfo) != claimPin {
		return result, guardPin, errors.New("scoped Vault projection TLS key does not match the enrolled claim peer")
	}
	tlsPins := map[[sha256.Size]byte]bool{guardPin: true}
	for _, id := range identities {
		key := sha256.Sum256(id.certificate.Leaf.RawSubjectPublicKeyInfo)
		if tlsPins[key] {
			return result, guardPin, errors.New("scoped Vault projection requires distinct role-specific TLS keys")
		}
		tlsPins[key] = true
	}
	keys := []string{p.Proof.Key.PublicKey, p.Opening.PublicKey}
	for _, step := range p.Opening.Steps {
		keys = append(keys, step.PublicKey)
	}
	for _, encoded := range keys {
		key, ok := scopedObservationSigningSPKI(encoded)
		if !ok || tlsPins[key] {
			return result, guardPin, errors.New("scoped Vault projection requires separate receipt, proof and TLS keys")
		}
	}
	return result, guardPin, nil
}

func (t scopedProjectionTransports) newProjectionWitnesses(scope scopedprojection.ScopeConfig,
	owners workloadobservation.DeploymentOpeningOwners, phase workloadobservation.DeploymentProjectionPhaseLayout, fence *scopedeffect.Client,
) (scopedprojection.PhaseClients, error) {
	plan, err := scopedplan.NewClient(scopedplan.ClientConfig{
		Transport: t.plan, Key: scope.Key, Layout: phase.Plan, OwnerURI: owners.Plan.Identity, Proofs: scope.Proofs, Openings: scope.Openings,
	})
	if err != nil {
		return scopedprojection.PhaseClients{}, err
	}
	profile, err := scopedprofile.NewClient(scopedprofile.ClientConfig{
		Transport: t.profile, Key: scope.Key, Layout: workloadobservation.ProfileOpeningLayout{After: phase.Plan.After, Profile: phase.Profile},
		OwnerURI: owners.Profile.Identity, Proofs: scope.Proofs, Openings: scope.Openings,
	})
	if err != nil {
		return scopedprojection.PhaseClients{}, err
	}
	return scopedprojection.PhaseClients{Plan: plan, Profile: profile, Fence: fence}, nil
}

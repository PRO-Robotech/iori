// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/PRO-Robotech/iori/internal/apigrpc"
	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/apiserver"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

type scopedObservationOpeningConfig struct {
	CoordinatorURI  string                        `json:"coordinatorUri"`
	IssuerURI       string                        `json:"issuerUri"`
	KeyID           string                        `json:"keyId"`
	PublicKey       string                        `json:"publicKey"`
	AuthoritySHA256 string                        `json:"authoritySha256"`
	Steps           []scopedObservationStepConfig `json:"steps"`
}

type scopedObservationStepConfig struct {
	Role         string `json:"role"`
	OwnerURI     string `json:"ownerUri"`
	KeyID        string `json:"keyId"`
	PublicKey    string `json:"publicKey"`
	Predecessors []int  `json:"predecessors,omitempty"`
}

func (c scopedObservationOpeningConfig) load(installation string, scope workloadobservation.ObservationOpeningScopePin) (
	workloadobservation.ObservationOpeningTrust, ed25519.PublicKey, error,
) {
	authority, err := ownerFingerprint(c.AuthoritySHA256)
	if err != nil || authority == ([sha256.Size]byte{}) {
		return workloadobservation.ObservationOpeningTrust{}, nil, errors.New("scoped observation requires a lowercase SHA-256 authority pin")
	}
	if !ownerhttp.ValidPeerURI(c.IssuerURI) || !jwsv1.ValidID(c.KeyID) ||
		len(c.Steps) == 0 || len(c.Steps) > walauthority.MaxObservationSteps {
		return workloadobservation.ObservationOpeningTrust{}, nil, errors.New("invalid scoped observation issuer or graph")
	}
	public, err := decodeProofKey(c.PublicKey)
	if err != nil {
		return workloadobservation.ObservationOpeningTrust{}, nil, err
	}
	steps := make([]workloadobservation.ObservationStep, 0, len(c.Steps))
	for i, step := range c.Steps {
		key, err := decodeProofKey(step.PublicKey)
		if err != nil {
			return workloadobservation.ObservationOpeningTrust{}, nil, err
		}
		owner := workloadobservation.ReceiptOwner{Role: workloadobservation.ReceiptRole(step.Role), Identity: step.OwnerURI}
		verifier, err := workloadobservation.NewOwnerReceiptVerifier(owner, step.KeyID, key)
		if err != nil {
			return workloadobservation.ObservationOpeningTrust{}, nil, err
		}
		if len(step.Predecessors) > i {
			return workloadobservation.ObservationOpeningTrust{}, nil, errors.New("scoped observation predecessors must precede their step")
		}
		predecessors := make([]uint16, 0, len(step.Predecessors))
		for _, predecessor := range step.Predecessors {
			if predecessor <= 0 || predecessor > i {
				return workloadobservation.ObservationOpeningTrust{}, nil, errors.New("scoped observation predecessors must precede their step")
			}
			predecessors = append(predecessors, uint16(predecessor))
		}
		steps = append(steps, workloadobservation.ObservationStep{Verifier: verifier, Predecessors: predecessors})
	}
	graph, err := workloadobservation.NewObservationGraph(installation, c.CoordinatorURI, steps)
	if err != nil {
		return workloadobservation.ObservationOpeningTrust{}, nil, err
	}
	return workloadobservation.ObservationOpeningTrust{
		Graph: graph, Issuer: c.IssuerURI, KeyID: c.KeyID, Authority: authority, Scope: scope,
	}, public, nil
}

type scopedObservationAPIConfig struct {
	OpeningSeedFile    string                      `json:"openingSeedFile"`
	Journal            scopedObservationJournal    `json:"journal"`
	Slots              []scopedObservationSlot     `json:"slots"`
	ProjectionMetadata []projectionMetadataAPISlot `json:"projectionMetadata,omitempty"`
}

type scopedObservationJournal struct {
	Quorum           walOwnerQuorum `json:"quorum"`
	Prefix           string         `json:"prefix"`
	WriterCommonName string         `json:"writerCommonName"`
	Slots            int            `json:"slots"`
}

type scopedObservationSlot struct {
	ID           string                             `json:"id"`
	Profile      apigrpc.ControllerProfile          `json:"profile"`
	OwnerURI     string                             `json:"ownerUri"`
	Target       scopedObservationTarget            `json:"target"`
	Opening      scopedObservationOpeningConfig     `json:"opening"`
	Guard        *scopedObservationGuardConfig      `json:"guard,omitempty"`
	Plan         *scopedObservationMetadataConfig   `json:"plan,omitempty"`
	ProfileClaim *scopedObservationMetadataConfig   `json:"profileClaim,omitempty"`
	Projection   *scopedObservationProjectionConfig `json:"projection,omitempty"`
}

type scopedObservationDomain struct {
	scope       workloadobservation.ObservationOpeningScopePin
	graph       [sha256.Size]byte
	authority   [sha256.Size]byte
	coordinator string
	issuer      string
	keyID       string
}

type scopedObservationTarget struct {
	AccountID        string `json:"accountId"`
	ProjectID        string `json:"projectId"`
	ApplicationID    string `json:"applicationId"`
	EnvironmentID    string `json:"environmentId"`
	ClusterID        string `json:"clusterId"`
	ControllerID     string `json:"controllerId"`
	WorkloadTargetID string `json:"workloadTargetId"`
	ComponentID      string `json:"componentId"`
}

func (t scopedObservationTarget) pin() workloadobservation.ObservationOpeningScopePin {
	return workloadobservation.ObservationOpeningScopePin{
		Address: store.Address{AccountID: t.AccountID, ProjectID: t.ProjectID,
			ApplicationID: t.ApplicationID, EnvironmentID: t.EnvironmentID},
		ClusterID: t.ClusterID, ControllerID: t.ControllerID, WorkloadTargetID: t.WorkloadTargetID, ComponentID: t.ComponentID,
	}
}

func (c Config) loadScopedObservation(ctx context.Context, loaded apiruntime.Config) (_ []apigrpc.ScopedObservationSlot, _ []apiserver.ScopedObservationGuard, _ []apiserver.ProjectionMetadataSlot, _ func() error, err error) {
	profile := c.Runtime.ScopedObservation
	if profile == nil {
		return nil, nil, nil, func() error { return nil }, nil
	}
	if loaded.Vault.Protected == nil || loaded.Controllers == nil || len(profile.Slots) == 0 ||
		profile.Journal.Slots <= 0 || profile.Journal.Slots > walauthority.MaxObservationSlots ||
		!jwsv1.ValidID(profile.Journal.WriterCommonName) || profile.Journal.WriterCommonName == "root" {
		return nil, nil, nil, nil, errors.New("scoped observation requires a protected workload profile, a dedicated writer and installed slots")
	}
	seed, err := readMaterial(profile.OpeningSeedFile, ed25519.SeedSize, true)
	defer clear(seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, nil, nil, nil, errors.New("invalid scoped observation signing seed")
	}
	signingKey := ed25519.NewKeyFromSeed(seed)
	defer clear(signingKey)
	writerConfig, err := profile.Journal.Quorum.etcdConfig(c.InstallationID)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	credentials, err := c.scopedObservationTLSCredentials(loaded)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if err := checkScopedObservationWriter(credentials, writerConfig.ClientCertificate, profile.Journal.WriterCommonName); err != nil {
		return nil, nil, nil, nil, err
	}
	journal, err := walauthority.NewEtcdObservationJournal(writerConfig, profile.Journal.Prefix, uint8(profile.Journal.Slots))
	if err != nil {
		return nil, nil, nil, nil, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, journal.Close())
		}
	}()

	credentials = append(credentials, writerConfig.ClientCertificate)
	proofKeys := c.scopedObservationProofKeys(loaded, credentials)
	receiptOwners := make(map[string]workloadobservation.ReceiptOwner)
	slots := make([]apigrpc.ScopedObservationSlot, 0, len(profile.Slots))
	guards := make([]apiserver.ScopedObservationGuard, 0)
	deliveryKeys := make(map[string]VaultRoleKey)
	signedDomains := make(map[scopedObservationDomain]bool)
	firstOpening := profile.Slots[0].Opening
	for i, slot := range profile.Slots {
		scope := slot.Target.pin()
		if err := slot.checkProfile(ctx, loaded); err != nil {
			return nil, nil, nil, nil, fmt.Errorf("scoped observation slot %d: %w", i, err)
		}
		trust, public, err := slot.Opening.load(c.InstallationID, scope)
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("scoped observation slot %d: %w", i, err)
		}
		if trust.Authority != journal.Authority() || !public.Equal(signingKey.Public()) {
			return nil, nil, nil, nil, fmt.Errorf("scoped observation slot %d has a different configured journal or issuer key", i)
		}
		if trust.Issuer != firstOpening.IssuerURI || trust.KeyID != firstOpening.KeyID || trust.Issuer == slot.Profile.PeerURI ||
			proofKeys[slot.Opening.PublicKey] {
			return nil, nil, nil, nil, fmt.Errorf("scoped observation slot %d requires a dedicated opening issuer and key", i)
		}

		domain := scopedObservationDomain{scope: scope, graph: trust.Graph.Digest(), authority: trust.Authority,
			coordinator: slot.Opening.CoordinatorURI, issuer: trust.Issuer, keyID: trust.KeyID}
		withGuard := slot.Guard != nil
		if guarded, seen := signedDomains[domain]; seen && (withGuard || guarded) {
			return nil, nil, nil, nil, errors.New("scoped observation Guard requires an unambiguous signed slot scope")
		}
		signedDomains[domain] = withGuard
		owner := workloadobservation.ReceiptOwner{Role: workloadobservation.ReceiptEffectRole, Identity: slot.OwnerURI}
		var foundEffect bool
		for _, step := range slot.Opening.Steps {
			receiptOwner := workloadobservation.ReceiptOwner{Role: workloadobservation.ReceiptRole(step.Role), Identity: step.OwnerURI}
			if known, exists := receiptOwners[step.PublicKey]; proofKeys[step.PublicKey] || (exists && known != receiptOwner) {
				return nil, nil, nil, nil, fmt.Errorf("scoped observation slot %d requires separate receipt keys for each owner role", i)
			}
			receiptOwners[step.PublicKey] = receiptOwner
			foundEffect = foundEffect || receiptOwner == owner
		}
		if !foundEffect {
			return nil, nil, nil, nil, fmt.Errorf("scoped observation slot %d has no step for its installed Effect owner", i)
		}
		signer, err := workloadobservation.NewObservationOpeningSigner(trust, signingKey)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		verifier, err := workloadobservation.NewObservationOpeningVerifier(trust, public)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		if slot.Guard != nil {
			proofKey := slot.Guard.Proof.Key
			prior, known := deliveryKeys[proofKey.PublicKey]
			if proofKey.PublicKey == slot.Opening.PublicKey || proofKeys[proofKey.PublicKey] || (known && prior != proofKey) {
				return nil, nil, nil, nil, errors.New("scoped Guard operation proof requires its own delivery signer")
			}
			deliveryKeys[proofKey.PublicKey] = proofKey
			guard, err := slot.loadGuard(ctx, loaded, trust, journal, uint8(profile.Journal.Slots))
			if err != nil {
				return nil, nil, nil, nil, fmt.Errorf("scoped observation Guard slot %d: %w", i, err)
			}
			guards = append(guards, guard)
		}
		plan, err := slot.loadPlanClaim()
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("scoped observation Plan slot %d: %w", i, err)
		}
		profileClaim, err := slot.loadProfileClaim()
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("scoped observation Profile slot %d: %w", i, err)
		}
		projectionClaim, err := slot.loadProjectionClaim(ctx, loaded, verifier)
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("scoped observation Projection slot %d: %w", i, err)
		}
		slots = append(slots, apigrpc.ScopedObservationSlot{
			ID: slot.ID, Profile: slot.Profile, Owner: owner, Openings: verifier, Signer: signer, Journal: journal,
			Plan: plan, ProfileClaim: profileClaim, Projection: projectionClaim,
		})
	}
	metadata := make([]apiserver.ProjectionMetadataSlot, 0, len(profile.ProjectionMetadata))
	metadataKeys := make(map[string]workloadobservation.ReceiptOwner)
	for i, slot := range profile.ProjectionMetadata {
		installed, err := slot.load(ctx, loaded, firstOpening, signingKey, journal, uint8(profile.Journal.Slots))
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("Projection metadata slot %d: %w", i, err)
		}
		for _, step := range slot.Opening.Steps {
			owner := workloadobservation.ReceiptOwner{Role: workloadobservation.ReceiptRole(step.Role), Identity: step.OwnerURI}
			prior, reused := metadataKeys[step.PublicKey]
			_, scopedReceipt := receiptOwners[step.PublicKey]
			_, deliverySigner := deliveryKeys[step.PublicKey]
			if proofKeys[step.PublicKey] || scopedReceipt || deliverySigner || (reused && prior != owner) {
				return nil, nil, nil, nil, errors.New("Projection metadata requires separate receipt signing keys")
			}
			metadataKeys[step.PublicKey] = owner
		}
		metadata = append(metadata, installed)
	}
	for key := range deliveryKeys {
		if _, used := receiptOwners[key]; used {
			return nil, nil, nil, nil, errors.New("scoped Guard operation proof and owner receipts require separate signing keys")
		}
	}
	signingPins := make(map[[sha256.Size]byte]bool)
	for _, certificate := range credentials {
		if certificate.Leaf != nil {
			signingPins[sha256.Sum256(certificate.Leaf.RawSubjectPublicKeyInfo)] = true
		}
	}
	for encoded := range proofKeys {
		if pin, ok := scopedObservationSigningSPKI(encoded); ok {
			signingPins[pin] = true
		}
	}
	for encoded := range receiptOwners {
		if pin, ok := scopedObservationSigningSPKI(encoded); ok {
			signingPins[pin] = true
		}
	}
	for encoded := range metadataKeys {
		if pin, ok := scopedObservationSigningSPKI(encoded); ok {
			signingPins[pin] = true
		}
	}
	for encoded := range deliveryKeys {
		if pin, ok := scopedObservationSigningSPKI(encoded); ok {
			signingPins[pin] = true
		}
	}
	if pin, ok := scopedObservationSigningSPKI(firstOpening.PublicKey); ok {
		signingPins[pin] = true
	}
	for _, slot := range slots {
		if slot.Projection != nil && signingPins[slot.Projection.PeerKeySHA256] {
			return nil, nil, nil, nil, errors.New("scoped Projection TLS key overlaps a signing role")
		}
		for _, claim := range []*apigrpc.ScopedMetadataSlot{slot.Plan, slot.ProfileClaim} {
			if claim != nil && signingPins[claim.PeerKeySHA256] {
				return nil, nil, nil, nil, errors.New("scoped metadata claim TLS key overlaps a signing role")
			}
		}
	}
	for _, entry := range metadata {
		slot := entry.Lifecycle
		for _, pin := range [][sha256.Size]byte{slot.PeerKeySHA256, slot.Participants.EffectPeerKey, slot.Participants.Plan.PeerKeySHA256} {
			if signingPins[pin] {
				return nil, nil, nil, nil, errors.New("Projection metadata TLS key overlaps an installed signing role")
			}
		}
	}
	return slots, guards, metadata, journal.Close, nil
}

func (s scopedObservationSlot) checkProfile(ctx context.Context, loaded apiruntime.Config) error {
	if !jwsv1.ValidID(s.ID) || !ownerhttp.ValidPeerURI(s.OwnerURI) {
		return errors.New("scoped Effect credential requires its exact slot and receipt owner")
	}
	return checkScopedObservationProfile(ctx, loaded, s.Profile, s.Target)
}

func checkScopedObservationProfile(ctx context.Context, loaded apiruntime.Config, profile apigrpc.ControllerProfile, target scopedObservationTarget) error {
	if !profile.Valid() || !ownerhttp.ValidPeerURI(profile.PeerURI) || profile.AccountID != target.AccountID ||
		profile.SubjectID != "service_account:"+target.ControllerID ||
		loaded.PrivateKaname.ServiceAccountClients[profile.ClientID] != target.ControllerID {
		return errors.New("scoped credential requires its exact account, subject and Kaname client")
	}
	current, found, err := loaded.Controllers.ReadControllerProfile(ctx, profile.PeerURI)
	if err != nil || !found || current != profile || ctx.Err() != nil {
		return errors.New("scoped credential does not match the installed controller profile")
	}
	return nil
}

func (c Config) scopedObservationTLSCredentials(loaded apiruntime.Config) ([]tls.Certificate, error) {
	walTLS, err := c.Platform.WAL.Owner.TLS.Load()
	if err != nil {
		return nil, fmt.Errorf("load WAL boundary TLS identity: %w", err)
	}
	certificates := []tls.Certificate{loaded.Listeners.PublicCertificate, loaded.Listeners.PrivateCertificate}
	for _, profile := range []*tls.Config{walTLS, loaded.PublicKaname.TLSConfig, loaded.PrivateKaname.TLSConfig,
		loaded.PublicKaname.RevocationTLSConfig, loaded.PrivateKaname.RevocationTLSConfig,
		loaded.Vault.Protected.Admission.TLSConfig, loaded.Vault.Protected.Admission.RevocationTLSConfig} {
		if profile != nil {
			certificates = append(certificates, profile.Certificates...)
		}
	}
	return certificates, nil
}

func checkScopedObservationWriter(certificates []tls.Certificate, writer tls.Certificate, commonName string) error {
	leaf := writer.Leaf
	if leaf == nil || leaf.Subject.CommonName != commonName {
		return errors.New("scoped observation writer must match the installed etcd common name")
	}
	for _, certificate := range certificates {
		if certificate.Leaf != nil && certificate.Leaf.Subject.CommonName == commonName {
			return errors.New("scoped observation writer requires its own etcd principal")
		}
	}
	if reusesKanameIdentity(certificates, leaf, "") {
		return errors.New("scoped observation writer requires separate TLS credential material")
	}
	for _, uri := range leaf.URIs {
		if reusesKanameIdentity(certificates, leaf, uri.String()) {
			return errors.New("scoped observation writer requires a separate TLS identity")
		}
	}
	return nil
}

func (c Config) scopedObservationProofKeys(loaded apiruntime.Config, certificates []tls.Certificate) map[string]bool {
	keys := make(map[string]bool)
	for _, key := range c.Runtime.Registration.Keys {
		keys[key.PublicKey] = true
	}
	for _, key := range c.Runtime.AssignmentProof.Keys {
		keys[key.PublicKey] = true
	}
	if transition := c.Runtime.TrustedBuildTransition; transition != nil {
		for _, key := range transition.Proofs.Keys {
			keys[key.PublicKey] = true
		}
	}
	if key := loaded.Vault.MetadataKey.Key; len(key) == ed25519.PrivateKeySize {
		keys[base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))] = true
	}
	if key := loaded.Vault.RoleKey.Key; len(key) == ed25519.PublicKeySize {
		keys[base64.RawURLEncoding.EncodeToString(key)] = true
	}
	for _, certificate := range certificates {
		if certificate.Leaf != nil {
			if public, ok := certificate.Leaf.PublicKey.(ed25519.PublicKey); ok {
				keys[base64.RawURLEncoding.EncodeToString(public)] = true
			}
		}
	}
	return keys
}

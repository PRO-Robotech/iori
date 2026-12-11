// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package scopedplan

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/scopedeffect"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

const (
	ProjectionMetadataPath = "/v1/scoped-workload-plan-projection-metadata"

	projectionMetadataPacketVersion = 2
	projectionMetadataOpeningCount  = 7
	maxProjectionMetadataPlanBytes  = workloadobservation.MaxProjectionMetadataRequestBytes + 4*(32<<10) + 1024
)

// ProjectionMetadataRoute pins the separate Plan caller credential, the
// Projection lifecycle identity and the workload's Vault endpoint and identity.
type ProjectionMetadataRoute struct {
	Slot                            string
	Identity                        workloadobservation.ProjectionMetadataIdentity
	CallerURI                       string
	CallerKeySHA256                 [sha256.Size]byte
	Vault                           vaultkv.Endpoint
	VaultAudience, ServiceAccountID string
	ClientID                        string
}

type ProjectionMetadataClientConfig struct {
	Transport ownerhttp.Config
	Key       workloadfence.Key
	OwnerURI  string
	Openings  *workloadobservation.ObservationOpeningVerifier
	Route     ProjectionMetadataRoute
}

type ProjectionMetadataHandlerConfig struct {
	Key      workloadfence.Key
	OwnerURI string
	Openings *workloadobservation.ObservationOpeningVerifier
	Route    ProjectionMetadataRoute
	Effect   ProjectionMetadataEffectReader
	Claims   ClaimClient
	Plans    effectreadback.ApprovedWorkloadPlanStore
	Material effectreadback.WorkloadProfileVerifier
	Signer   *workloadobservation.OwnerReceiptSigner
	Timeout  time.Duration
}

type ProjectionMetadataEffectReader interface {
	ReadProjectionMetadata(context.Context, string, workloadobservation.ObservationTarget, uint16, []workloadobservation.ObservationOutcome) (
		scopedeffect.Result, workloadobservation.ObservationOutcome, error)
}

// NewProjectionMetadataClient pins the Projection credential and both
// metadata Plan brackets.
func NewProjectionMetadataClient(config ProjectionMetadataClientConfig) (*Client, error) {
	scope, err := newProjectionMetadataPlanScope(config.Key, config.OwnerURI, config.Openings, config.Route)
	transport := config.Transport
	if err != nil || (transport.Path != "" && transport.Path != ProjectionMetadataPath) ||
		transport.Timeout <= 0 || transport.Timeout > vaultkv.MaxOperationTime || len(transport.ClientCertificate.Certificate) == 0 {
		return nil, ErrConfig
	}
	leaf, err := x509.ParseCertificate(transport.ClientCertificate.Certificate[0])
	if err != nil || !scope.matchesCaller(leaf) {
		return nil, ErrConfig
	}
	transport.Path = ProjectionMetadataPath
	transport.RequestLimit, transport.ResponseLimit = maxProjectionMetadataPlanBytes, maxResponseBytes
	client, err := ownerhttp.New(transport)
	if err != nil {
		return nil, err
	}
	return &Client{transport: client, projectionMetadata: &scope}, nil
}

// NewProjectionMetadataHandler exposes only the metadata Plan brackets to the
// exact enrolled Projection certificate.
func NewProjectionMetadataHandler(config ProjectionMetadataHandlerConfig) (http.Handler, error) {
	scope, err := newProjectionMetadataPlanScope(config.Key, config.OwnerURI, config.Openings, config.Route)
	if err != nil || config.Timeout <= 0 || config.Timeout > vaultkv.MaxOperationTime ||
		!configured(config.Effect, config.Claims, config.Plans, config.Material, config.Signer) ||
		!config.Openings.MatchesProjectionMetadataReceiptSigner(2, config.Signer) ||
		!config.Openings.MatchesProjectionMetadataReceiptSigner(6, config.Signer) {
		return nil, ErrConfig
	}
	return &handler{
		config: HandlerConfig{Openings: config.Openings, Claims: config.Claims, Plans: config.Plans,
			Material: config.Material, Signer: config.Signer, Timeout: config.Timeout},
		peers:              map[string]handlerPeer{config.Route.CallerURI: {key: config.Route.CallerKeySHA256}},
		projectionMetadata: &scope, metadataEffect: config.Effect,
	}, nil
}

type projectionMetadataPlanRequest struct {
	Version      int                                         `json:"version"`
	Challenge    string                                      `json:"requestId"`
	Query        workloadobservation.ProjectionMetadataQuery `json:"query"`
	OpeningStep  uint16                                      `json:"openingStep"`
	Openings     workloadobservation.PlanOpeningSet          `json:"openings"`
	Predecessors []workloadobservation.ObservationOutcome    `json:"predecessors,omitempty"`
}

func (r projectionMetadataPlanRequest) valid() bool {
	_, valid := workloadobservation.ProjectionMetadataPlanOpeningLayout(r.OpeningStep)
	return r.Version == projectionMetadataPacketVersion && valid && jwsv1.ValidJTI(r.Challenge) &&
		r.Openings.Before != "" && r.Openings.Material != "" && r.Openings.After != "" && len(r.Predecessors) <= 1
}

// ReadProjectionMetadata independently authenticates the selected bracket and
// returns its ordered outcomes, or nil for authenticated absence or mismatch.
func (c *Client) ReadProjectionMetadata(ctx context.Context, query workloadobservation.ProjectionMetadataQuery,
	challenge string, signed workloadobservation.ProjectionMetadataOpenings, openingStep uint16,
	predecessors []workloadobservation.ObservationOutcome,
) (*Readback, error) {
	if c == nil || c.projectionMetadata == nil || ctx == nil || ctx.Err() != nil {
		return nil, ownerhttp.ErrUnavailable
	}
	layout, valid := workloadobservation.ProjectionMetadataPlanOpeningLayout(openingStep)
	if !valid || len(signed.Openings) != projectionMetadataOpeningCount {
		return nil, ownerhttp.ErrInvalidRequest
	}
	packet := projectionMetadataPlanRequest{
		Version: projectionMetadataPacketVersion, Challenge: challenge, Query: query, OpeningStep: openingStep,
		Openings: workloadobservation.PlanOpeningSet{
			Before: signed.Openings[layout.Before-1], Material: signed.Openings[layout.Material-1], After: signed.Openings[layout.After-1],
		},
		Predecessors: predecessors,
	}
	verified, err := c.projectionMetadata.verify(time.Now(), packet)
	if err != nil {
		return nil, ownerhttp.ErrInvalidRequest
	}
	return c.postReadback(ctx, packet, verified, maxProjectionMetadataPlanBytes)
}

type projectionMetadataPlanScope struct {
	key      workloadfence.Key
	owner    workloadobservation.ReceiptOwner
	openings *workloadobservation.ObservationOpeningVerifier
	route    ProjectionMetadataRoute
}

func newProjectionMetadataPlanScope(key workloadfence.Key, ownerURI string, openings *workloadobservation.ObservationOpeningVerifier,
	route ProjectionMetadataRoute,
) (projectionMetadataPlanScope, error) {
	owner := workloadobservation.ReceiptOwner{Role: workloadobservation.ReceiptPlanRole, Identity: ownerURI}
	identity := route.Identity
	origin, err := ioriclient.NormalizeOrigin(route.Vault.Origin)
	if err != nil || origin != route.Vault.Origin || !validPlanKey(key) || !jwsv1.ValidID(route.Slot) || !ownerhttp.ValidPeerURI(ownerURI) ||
		!ownerhttp.ValidPeerURI(identity.PeerURI) || identity.PeerURI == ownerURI || identity.PeerKeySHA256 == ([sha256.Size]byte{}) ||
		!ownerhttp.ValidPeerURI(route.CallerURI) || route.CallerURI == ownerURI || route.CallerURI == identity.PeerURI ||
		route.CallerKeySHA256 == ([sha256.Size]byte{}) || route.CallerKeySHA256 == identity.PeerKeySHA256 ||
		!workloaddelivery.ValidSubjectID(identity.SubjectID) || !jwsv1.ValidID(identity.ClientID) || identity.AccountID != key.Address.AccountID ||
		route.Vault.AuthMode != vaultkv.AuthProtectedOAuth || route.Vault.Validate() != nil ||
		!workloaddelivery.ValidSubjectTokenAudience(route.VaultAudience) || !jwsv1.ValidID(route.ServiceAccountID) ||
		!jwsv1.ValidID(route.ClientID) || route.ClientID == identity.ClientID {
		return projectionMetadataPlanScope{}, ErrConfig
	}
	for _, step := range []uint16{2, 6} {
		enrolled, ok := openings.ProjectionMetadataStepOwner(step)
		if !ok || enrolled != owner {
			return projectionMetadataPlanScope{}, ErrConfig
		}
	}
	return projectionMetadataPlanScope{key: key, owner: owner, openings: openings, route: route}, nil
}

func (s projectionMetadataPlanScope) matchesCaller(leaf *x509.Certificate) bool {
	if !ownerhttp.MatchesPeerURI(leaf, s.route.CallerURI) || sha256.Sum256(leaf.RawSubjectPublicKeyInfo) != s.route.CallerKeySHA256 {
		return false
	}
	key, _ := leaf.PublicKey.(ed25519.PublicKey)
	return !s.openings.UsesSigningKey(key)
}

func (s projectionMetadataPlanScope) verify(now time.Time, packet projectionMetadataPlanRequest) (planRead, error) {
	query := packet.Query
	placement, valid := query.TargetScope()
	layout, _ := workloadobservation.ProjectionMetadataPlanOpeningLayout(packet.OpeningStep)
	route := s.route
	if !packet.valid() || !valid || placement.Address != s.key.Address || query.Scope.InstallationID != s.key.InstallationID ||
		query.FenceTargetID != s.key.TargetID || vaultkv.Endpoint(query.Vault) != route.Vault || query.VaultAudience != route.VaultAudience ||
		query.ServiceAccountID != route.ServiceAccountID || query.ClientID != route.ClientID {
		return planRead{}, errEvidence
	}
	digest, err := workloadobservation.ProjectionMetadataRequestDigest(route.Identity, route.Slot, packet.Challenge, query)
	if err != nil {
		return planRead{}, errEvidence
	}
	openings, err := s.openings.VerifyProjectionMetadataPlanOpenings(now, packet.Openings, packet.OpeningStep, digest, packet.Predecessors,
		func(layout workloadobservation.PlanOpeningLayout, target workloadobservation.ObservationTarget) ([3]string, error) {
			scope := query.Scope
			if target.Scope != placement || target.ClusterID != scope.ClusterID || target.ComponentID != scope.ComponentID ||
				target.ProfileID != scope.ProfileID || target.ProfileDigest != scope.ProfileDigest || target.WorkloadTargetID != query.FenceTargetID ||
				route.Identity.SubjectID != "service_account:"+target.ControllerID {
				return [3]string{}, errEvidence
			}
			return s.selectors(layout, target, workloadobservation.ProjectionMetadataRequest{Digest: digest, Query: query})
		})
	if err != nil {
		return planRead{}, errEvidence
	}
	target := openings.Material.Target()
	fence, err := scopedeffect.SelectionFor(s.key, target)
	if err != nil {
		return planRead{}, errEvidence
	}
	selection := planSelection(s.key, target)
	return planRead{
		version: projectionMetadataPacketVersion, layout: layout, openings: openings, selection: selection, fence: fence,
		predecessors: packet.Predecessors, inventory: query.FenceInventoryDigest,
		matchPlan: func(plan *effectreadback.WorkloadPlan) bool {
			return matchesProjectionMetadataPlan(selection, query, plan)
		},
	}, nil
}

func (s projectionMetadataPlanScope) selectors(layout workloadobservation.PlanOpeningLayout, target workloadobservation.ObservationTarget,
	request workloadobservation.ProjectionMetadataRequest,
) ([3]string, error) {
	before, err := scopedeffect.ProjectionMetadataSelectorDigest(s.key, target, layout.Before)
	if err != nil {
		return [3]string{}, err
	}
	material, err := ProjectionMetadataPlanSelector(layout.Material, s.owner, target, request)
	if err != nil {
		return [3]string{}, err
	}
	after, err := scopedeffect.ProjectionMetadataSelectorDigest(s.key, target, layout.After)
	if err != nil {
		return [3]string{}, err
	}
	return [3]string{before, material, after}, nil
}

// ProjectionMetadataPlanSelector binds a metadata material step to the Plan
// receipt owner, installed target and exact request authenticated at Begin.
func ProjectionMetadataPlanSelector(step uint16, owner workloadobservation.ReceiptOwner, target workloadobservation.ObservationTarget,
	request workloadobservation.ProjectionMetadataRequest,
) (string, error) {
	if (step != 2 && step != 6) || owner.Role != workloadobservation.ReceiptPlanRole || !ownerhttp.ValidPeerURI(owner.Identity) ||
		!workloaddelivery.ValidMaterialDigest(request.Digest) {
		return "", errEvidence
	}
	raw, err := json.Marshal(struct {
		Step          uint16
		Owner         workloadobservation.ReceiptOwner
		Target        workloadobservation.ObservationTarget
		RequestDigest string
	}{step, owner, target, request.Digest})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(append([]byte("iori-projection-metadata-plan-selector/v1\x00"), raw...))), nil
}

func matchesProjectionMetadataPlan(selection effectreadback.WorkloadProfileQuery, query workloadobservation.ProjectionMetadataQuery,
	plan *effectreadback.WorkloadPlan,
) bool {
	scope := query.Scope
	return plan != nil && plan.Scope == selection.Scope && plan.Target == selection.Target &&
		plan.ComponentID == selection.ComponentID && plan.ClusterID == scope.ClusterID &&
		plan.NamespaceUID == scope.NamespaceUID && plan.ServiceAccountUID == scope.ServiceAccountUID &&
		plan.ProfileID == scope.ProfileID && plan.ProfileDigest == scope.ProfileDigest && plan.LaunchPlanDigest == scope.LaunchPlanDigest &&
		plan.ACLDigest == query.ACLDigest && plan.VaultAuthMount == "" && plan.VaultRole == "" && plan.VaultAudience == query.VaultAudience &&
		plan.DirectDelivery != nil && plan.DirectDelivery.MaterialDigest == query.MaterialDigest &&
		workloaddelivery.ValidFederatedAudiences(plan.DirectDelivery.SubjectTokenAudience, plan.DirectDelivery.FederationTokenAudience, query.VaultAudience)
}

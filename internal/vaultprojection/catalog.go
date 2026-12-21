// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"slices"
	"strings"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/google/uuid"
)

// Catalog is the external provisioner's current inventory of exact candidates.
// Listed coordinates are discovery hints. They confer no access without
// fresh candidate authorization from Iori and Kaname.
type Catalog struct {
	Version  int              `json:"version"`
	Subjects []CatalogSubject `json:"subjects"`
}

type CatalogSubject struct {
	SubjectID            string                                   `json:"subjectId"`
	Candidates           []vaultgrant.ProjectionCandidateSelector `json:"candidates"`
	PendingEnrollments   []vaultgrant.ProjectionIntentEnrollment  `json:"pendingEnrollments,omitempty"`
	PublishedEnrollments []vaultgrant.ProjectionIntentEnrollment  `json:"publishedEnrollments,omitempty"`
	ProjectEnrollments   []vaultgrant.ProjectProjectionScope      `json:"projectEnrollments,omitempty"`
}

type CatalogSource struct {
	authority        vaultgrant.ProjectionCandidateSource
	discovery        vaultgrant.PendingProjectionSource
	published        vaultgrant.PublishedProjectionSource
	projects         vaultgrant.ProjectProjectionSource
	primaryMount     string
	subjects         map[ProjectionKey]catalogEntry
	keys             []ProjectionKey
	humanVaultClient string
	changedHumans    map[ProjectionKey]bool
}

type catalogEntry struct {
	entityID             string
	candidates           []vaultgrant.ProjectionCandidateSelector
	pendingEnrollments   []vaultgrant.ProjectionIntentEnrollment
	publishedEnrollments []vaultgrant.ProjectionIntentEnrollment
	projectEnrollments   []vaultgrant.ProjectProjectionScope
}

const (
	errHumanProjectionScopesUnavailable projectionUnavailableError = "read human projection scopes via Iori API: unavailable"

	// ErrNativeWorkloadCandidatesUnavailable identifies a failed Iori API candidate read.
	ErrNativeWorkloadCandidatesUnavailable projectionUnavailableError = "read native workload candidates via Iori API: unavailable"
)

// catalogChange carries a reason from two validated observations to the reconciler.
type catalogChange string

const (
	pendingCandidatesChanged  catalogChange = "pending_candidates_changed"
	pendingCandidatesUnbound  catalogChange = "pending_candidates_unbound"
	publishedInventoryChanged catalogChange = "published_inventory_changed"
	projectInventoryChanged   catalogChange = "project_inventory_changed"
)

func (catalogChange) Error() string { return ErrProjectionUnavailable.Error() }
func (catalogChange) Unwrap() error { return ErrProjectionUnavailable }

func desiredUnavailable(err error) error {
	if change, ok := err.(catalogChange); ok {
		return change
	}
	return ErrProjectionUnavailable
}

// NewCatalogSource binds a full inventory to the exact enrolled Vault entities.
// An explicitly empty inventory marks a closed bootstrap with no identities.
// To retire all access, an enrolled subject remains in the catalog with an
// explicit empty candidate list until the empty ACL has been applied.
func NewCatalogSource(config Config, catalog Catalog, entityIDs map[string]string, authority vaultgrant.ProjectionCandidateSource,
	discovery vaultgrant.PendingProjectionSource, published vaultgrant.PublishedProjectionSource,
	projects ...vaultgrant.ProjectProjectionSource,
) (*CatalogSource, error) {
	if authority == nil || catalog.Version != 1 || catalog.Subjects == nil || entityIDs == nil ||
		len(catalog.Subjects) != len(entityIDs) || len(projects) > 1 ||
		!jwsv1.ValidID(config.InstallationID) || !journalDigestPattern.MatchString(config.ProfileDigest) {
		return nil, ErrProjectionUnavailable
	}
	result := &CatalogSource{authority: authority, discovery: discovery, published: published,
		primaryMount: config.Endpoint.KVMount, subjects: make(map[ProjectionKey]catalogEntry, len(entityIDs))}
	if len(projects) == 1 {
		result.projects = projects[0]
	}
	var hasExact, hasProjects bool
	for _, subject := range catalog.Subjects {
		key := ProjectionKey{InstallationID: config.InstallationID, ProfileDigest: config.ProfileDigest, SubjectID: subject.SubjectID}
		entityID := entityIDs[subject.SubjectID]
		if _, exists := result.subjects[key]; exists || !key.Valid() || !jwsv1.ValidID(entityID) || subject.Candidates == nil {
			return nil, ErrProjectionUnavailable
		}
		for _, candidate := range subject.Candidates {
			if candidate.SubjectID != key.SubjectID {
				return nil, ErrProjectionUnavailable
			}
		}
		if !validCatalogEnrollments(key.SubjectID, subject.PendingEnrollments) || !validCatalogEnrollments(key.SubjectID, subject.PublishedEnrollments) ||
			!validCatalogProjects(key.SubjectID, subject.ProjectEnrollments) ||
			(len(subject.PendingEnrollments) != 0 && discovery == nil) || (len(subject.PublishedEnrollments) != 0 && published == nil) ||
			(len(subject.ProjectEnrollments) != 0 && (result.projects == nil || discovery == nil || published == nil)) {
			return nil, ErrProjectionUnavailable
		}
		hasExact = hasExact || len(subject.Candidates)+len(subject.PendingEnrollments)+len(subject.PublishedEnrollments) != 0
		hasProjects = hasProjects || len(subject.ProjectEnrollments) != 0
		result.subjects[key] = catalogEntry{entityID: entityID, candidates: slices.Clone(subject.Candidates),
			pendingEnrollments: slices.Clone(subject.PendingEnrollments), publishedEnrollments: slices.Clone(subject.PublishedEnrollments),
			projectEnrollments: slices.Clone(subject.ProjectEnrollments)}
		result.keys = append(result.keys, key)
	}
	// All subjects in this process share the same candidate authority peer.
	if hasExact && hasProjects {
		return nil, ErrProjectionUnavailable
	}
	slices.SortFunc(result.keys, func(a, b ProjectionKey) int {
		return strings.Compare(a.SubjectID, b.SubjectID)
	})
	return result, nil
}

func validCatalogEnrollments(subject string, enrollments []vaultgrant.ProjectionIntentEnrollment) bool {
	seen := make(map[vaultgrant.ProjectionIntentEnrollment]struct{}, len(enrollments))
	for _, enrollment := range enrollments {
		if _, duplicate := seen[enrollment]; duplicate || !enrollment.Valid() || enrollment.SubjectID != subject {
			return false
		}
		seen[enrollment] = struct{}{}
	}
	return true
}

func (s *CatalogSource) Keys() []ProjectionKey { return slices.Clone(s.keys) }

func (s *CatalogSource) ReadDesired(ctx context.Context, key ProjectionKey) (Desired, error) {
	entry, ok := s.subjects[key]
	if !ok || ctx.Err() != nil {
		return Desired{}, ErrProjectionUnavailable
	}
	pendingEnrollments, publishedEnrollments := entry.pendingEnrollments, entry.publishedEnrollments
	dynamic, projects, err := s.readProjectEnrollments(ctx, key, entry.projectEnrollments)
	if err != nil {
		return Desired{}, err
	}
	projectCatalog := len(entry.projectEnrollments) != 0
	if projectCatalog {
		pendingEnrollments, publishedEnrollments = dynamic, dynamic
	} else if s.humanVaultClient != "" {
		dynamic = pendingEnrollments
	}
	human := s.humanVaultClient != ""
	recheckPending := projectCatalog || human
	pendingSnapshots := make([][]vaultgrant.ProjectionCandidateSelector, len(dynamic))
	selectors := slices.Clone(entry.candidates)
	for i, enrollment := range pendingEnrollments {
		pending, err := s.readPendingCandidates(ctx, key, enrollment)
		if err != nil {
			return Desired{}, err
		}
		if recheckPending {
			pendingSnapshots[i] = slices.Clone(pending)
		}
		selectors = append(selectors, pending...)
	}
	desired := Desired{Key: key, EntityID: entry.entityID, HumanPolicy: human}
	seen := make(map[vaultgrant.ProjectionCandidateSelector]struct{}, len(selectors))
	for _, selector := range selectors {
		if _, duplicate := seen[selector]; duplicate {
			continue
		}
		seen[selector] = struct{}{}
		if err := s.addCandidate(ctx, &desired, selector); err != nil {
			return Desired{}, err
		}
	}
	observed := make([]publishedObservation, len(publishedEnrollments))
	for i, enrollment := range publishedEnrollments {
		inventory, err := s.addPublishedCandidates(ctx, &desired, enrollment)
		if err != nil {
			return Desired{}, err
		}
		if recheckPending {
			if inventory.vaultClientID == "" && (!human || len(pendingSnapshots[i]) != 0) {
				return Desired{}, ErrProjectionUnavailable
			}
			if inventory.vaultClientID != "" && human && inventory.vaultClientID != s.humanVaultClient {
				return Desired{}, ErrProjectionUnavailable
			}
			for _, selector := range pendingSnapshots[i] {
				if selector.ClientID != inventory.vaultClientID {
					return Desired{}, ErrProjectionUnavailable
				}
			}
		}
		observed[i] = inventory
	}
	for i, enrollment := range dynamic {
		pending, err := s.readPendingCandidates(ctx, key, enrollment)
		if err != nil {
			return Desired{}, ErrProjectionUnavailable
		}
		if !slices.Equal(pending, pendingSnapshots[i]) {
			if human && slices.ContainsFunc(pending, func(selector vaultgrant.ProjectionCandidateSelector) bool {
				return selector.ClientID != s.humanVaultClient
			}) {
				return Desired{}, pendingCandidatesUnbound
			}
			return Desired{}, pendingCandidatesChanged
		}
	}
	// A publication can change the set of selectors while they are being
	// checked. Confirm every enrolled inventory after all exact decisions.
	for i, enrollment := range publishedEnrollments {
		page, _, err := s.readPublishedPage(ctx, vaultgrant.PublishedProjectionRequest{
			InstallationID: key.InstallationID, ProfileDigest: key.ProfileDigest, Scope: enrollment, EpochOnly: true,
		})
		if err != nil {
			return Desired{}, ErrProjectionUnavailable
		}
		if observePublishedPage(page) != observed[i] {
			return Desired{}, publishedInventoryChanged
		}
	}
	for i, scope := range entry.projectEnrollments {
		current, err := s.readProject(ctx, key, scope)
		if err != nil {
			return Desired{}, ErrProjectionUnavailable
		}
		if !slices.Equal(current, projects[i]) {
			return Desired{}, projectInventoryChanged
		}
	}
	return desired, nil
}

func (s *CatalogSource) addCandidate(ctx context.Context, desired *Desired, selector vaultgrant.ProjectionCandidateSelector) error {
	challenge, err := uuid.NewRandom()
	if err != nil {
		return ErrProjectionUnavailable
	}
	key := desired.Key
	candidate, err := s.authority.ReadCandidate(ctx, vaultgrant.ProjectionCandidateRequest{
		InstallationID: key.InstallationID, ProfileDigest: key.ProfileDigest, AttemptID: challenge.String(), Scope: selector,
	})
	if err != nil || ctx.Err() != nil {
		return ErrProjectionUnavailable
	}
	if candidate != nil {
		if candidate.Scope != selector || s.primaryMount == "" || !validKVRule(s.primaryMount, candidate.ACL) {
			return ErrProjectionUnavailable
		}
		desired.Rules = append(desired.Rules, candidate.ACL)
	}
	return nil
}

type publishedObservation struct {
	epoch         string
	vaultClientID string
}

func observePublishedPage(page *vaultgrant.PublishedProjectionPage) publishedObservation {
	if page == nil {
		return publishedObservation{}
	}
	return publishedObservation{epoch: page.Epoch, vaultClientID: page.VaultClientID}
}

func (s *CatalogSource) addPublishedCandidates(ctx context.Context, desired *Desired, enrollment vaultgrant.ProjectionIntentEnrollment) (publishedObservation, error) {
	q := vaultgrant.PublishedProjectionRequest{InstallationID: desired.Key.InstallationID, ProfileDigest: desired.Key.ProfileDigest, Scope: enrollment}
	var observed publishedObservation
	for {
		page, selectors, err := s.readPublishedPage(ctx, q)
		if err != nil {
			return publishedObservation{}, err
		}
		current := observePublishedPage(page)
		if q.After == nil {
			observed = current
		} else if current != observed {
			return publishedObservation{}, ErrProjectionUnavailable
		}
		for _, selector := range selectors {
			if err := s.addCandidate(ctx, desired, selector); err != nil {
				return publishedObservation{}, err
			}
		}
		if page == nil || page.Next == nil {
			return observed, nil
		}
		q.After = page.Next
	}
}

func (s *CatalogSource) readPublishedPage(ctx context.Context, q vaultgrant.PublishedProjectionRequest) (*vaultgrant.PublishedProjectionPage, []vaultgrant.ProjectionCandidateSelector, error) {
	challenge, err := uuid.NewRandom()
	if err != nil {
		return nil, nil, ErrProjectionUnavailable
	}
	q.AttemptID = challenge.String()
	page, err := s.published.ReadPublishedVersions(ctx, q)
	if err != nil || ctx.Err() != nil || (page == nil && q.After != nil) {
		return nil, nil, ErrProjectionUnavailable
	}
	if page == nil {
		return nil, nil, nil
	}
	selectors, valid := page.Selectors(q)
	if !valid {
		return nil, nil, ErrProjectionUnavailable
	}
	return page, selectors, nil
}

func (s *CatalogSource) readPendingCandidates(ctx context.Context, key ProjectionKey, enrollment vaultgrant.ProjectionIntentEnrollment) ([]vaultgrant.ProjectionCandidateSelector, error) {
	challenge, err := uuid.NewRandom()
	if err != nil {
		return nil, ErrProjectionUnavailable
	}
	query := vaultgrant.PendingProjectionRequest{InstallationID: key.InstallationID, ProfileDigest: key.ProfileDigest,
		AttemptID: challenge.String(), Scope: enrollment}
	pending, err := s.discovery.ReadPendingCandidates(ctx, query)
	if err != nil || ctx.Err() != nil || !query.MatchesCandidates(pending) {
		return nil, ErrProjectionUnavailable
	}
	return pending, nil
}

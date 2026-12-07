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
}

type CatalogSource struct {
	authority    vaultgrant.ProjectionCandidateSource
	discovery    vaultgrant.PendingProjectionSource
	published    vaultgrant.PublishedProjectionSource
	primaryMount string
	subjects     map[ProjectionKey]catalogEntry
	keys         []ProjectionKey
}

type catalogEntry struct {
	entityID             string
	candidates           []vaultgrant.ProjectionCandidateSelector
	pendingEnrollments   []vaultgrant.ProjectionIntentEnrollment
	publishedEnrollments []vaultgrant.ProjectionIntentEnrollment
}

// NewCatalogSource binds a full inventory to the exact enrolled Vault entities.
// To retire all access, an enrolled subject remains in the catalog with an
// explicit empty candidate list until the empty ACL has been applied.
func NewCatalogSource(config Config, catalog Catalog, entityIDs map[string]string, authority vaultgrant.ProjectionCandidateSource,
	discovery vaultgrant.PendingProjectionSource, published vaultgrant.PublishedProjectionSource,
) (*CatalogSource, error) {
	if authority == nil || catalog.Version != 1 || len(entityIDs) == 0 || len(catalog.Subjects) != len(entityIDs) {
		return nil, ErrProjectionUnavailable
	}
	result := &CatalogSource{authority: authority, discovery: discovery, published: published,
		primaryMount: config.Endpoint.KVMount, subjects: make(map[ProjectionKey]catalogEntry, len(entityIDs))}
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
			(len(subject.PendingEnrollments) != 0 && discovery == nil) || (len(subject.PublishedEnrollments) != 0 && published == nil) {
			return nil, ErrProjectionUnavailable
		}
		result.subjects[key] = catalogEntry{entityID: entityID, candidates: slices.Clone(subject.Candidates),
			pendingEnrollments: slices.Clone(subject.PendingEnrollments), publishedEnrollments: slices.Clone(subject.PublishedEnrollments)}
		result.keys = append(result.keys, key)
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
	selectors, err := s.candidateSelectors(ctx, key, entry)
	if err != nil {
		return Desired{}, err
	}
	desired := Desired{Key: key, EntityID: entry.entityID}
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
	observed := make([]publishedObservation, len(entry.publishedEnrollments))
	for i, enrollment := range entry.publishedEnrollments {
		inventory, err := s.addPublishedCandidates(ctx, &desired, enrollment)
		if err != nil {
			return Desired{}, err
		}
		observed[i] = inventory
	}
	// A publication can change the set of selectors while they are being
	// checked. Confirm every enrolled inventory after all exact decisions.
	for i, enrollment := range entry.publishedEnrollments {
		page, _, err := s.readPublishedPage(ctx, vaultgrant.PublishedProjectionRequest{
			InstallationID: key.InstallationID, ProfileDigest: key.ProfileDigest, Scope: enrollment, EpochOnly: true,
		})
		if err != nil || observePublishedPage(page) != observed[i] {
			return Desired{}, ErrProjectionUnavailable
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

func (s *CatalogSource) candidateSelectors(ctx context.Context, key ProjectionKey, entry catalogEntry) ([]vaultgrant.ProjectionCandidateSelector, error) {
	selectors := slices.Clone(entry.candidates)
	for _, enrollment := range entry.pendingEnrollments {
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
		selectors = append(selectors, pending...)
	}
	return selectors, nil
}

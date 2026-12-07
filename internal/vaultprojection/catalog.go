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
	SubjectID          string                                   `json:"subjectId"`
	Candidates         []vaultgrant.ProjectionCandidateSelector `json:"candidates"`
	PendingEnrollments []vaultgrant.ProjectionIntentEnrollment  `json:"pendingEnrollments,omitempty"`
}

type CatalogSource struct {
	authority vaultgrant.ProjectionCandidateSource
	discovery vaultgrant.PendingProjectionSource
	subjects  map[ProjectionKey]catalogEntry
	keys      []ProjectionKey
}

type catalogEntry struct {
	entityID           string
	candidates         []vaultgrant.ProjectionCandidateSelector
	pendingEnrollments []vaultgrant.ProjectionIntentEnrollment
}

// NewCatalogSource binds a full inventory to the exact enrolled Vault entities.
// To retire all access, an enrolled subject remains in the catalog with an
// explicit empty candidate list until the empty ACL has been applied.
func NewCatalogSource(config Config, catalog Catalog, entityIDs map[string]string, authority vaultgrant.ProjectionCandidateSource,
	discovery vaultgrant.PendingProjectionSource,
) (*CatalogSource, error) {
	if authority == nil || catalog.Version != 1 || len(entityIDs) == 0 || len(catalog.Subjects) != len(entityIDs) {
		return nil, ErrProjectionUnavailable
	}
	result := &CatalogSource{authority: authority, discovery: discovery, subjects: make(map[ProjectionKey]catalogEntry, len(entityIDs))}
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
		seen := make(map[vaultgrant.ProjectionIntentEnrollment]struct{}, len(subject.PendingEnrollments))
		for _, enrollment := range subject.PendingEnrollments {
			if _, duplicate := seen[enrollment]; duplicate || !enrollment.Valid() || enrollment.SubjectID != key.SubjectID || discovery == nil {
				return nil, ErrProjectionUnavailable
			}
			seen[enrollment] = struct{}{}
		}
		result.subjects[key] = catalogEntry{entityID: entityID, candidates: slices.Clone(subject.Candidates),
			pendingEnrollments: slices.Clone(subject.PendingEnrollments)}
		result.keys = append(result.keys, key)
	}
	slices.SortFunc(result.keys, func(a, b ProjectionKey) int {
		return strings.Compare(a.SubjectID, b.SubjectID)
	})
	return result, nil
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
		challenge, err := uuid.NewRandom()
		if err != nil {
			return Desired{}, ErrProjectionUnavailable
		}
		candidate, err := s.authority.ReadCandidate(ctx, vaultgrant.ProjectionCandidateRequest{
			InstallationID: key.InstallationID, ProfileDigest: key.ProfileDigest, AttemptID: challenge.String(), Scope: selector,
		})
		if err != nil || ctx.Err() != nil {
			return Desired{}, ErrProjectionUnavailable
		}
		if candidate == nil {
			continue
		}
		if candidate.Scope != selector {
			return Desired{}, ErrProjectionUnavailable
		}
		desired.Rules = append(desired.Rules, candidate.ACL)
	}
	return desired, nil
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

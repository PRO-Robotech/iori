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
	SubjectID  string                                   `json:"subjectId"`
	Candidates []vaultgrant.ProjectionCandidateSelector `json:"candidates"`
}

type CatalogSource struct {
	authority vaultgrant.ProjectionCandidateSource
	subjects  map[ProjectionKey]catalogEntry
	keys      []ProjectionKey
}

type catalogEntry struct {
	entityID   string
	candidates []vaultgrant.ProjectionCandidateSelector
}

// NewCatalogSource binds a full inventory to the exact enrolled Vault entities.
// To retire all access, an enrolled subject remains in the catalog with an
// explicit empty candidate list until the empty ACL has been applied.
func NewCatalogSource(config Config, catalog Catalog, entityIDs map[string]string, authority vaultgrant.ProjectionCandidateSource) (*CatalogSource, error) {
	if authority == nil || catalog.Version != 1 || len(entityIDs) == 0 || len(catalog.Subjects) != len(entityIDs) {
		return nil, ErrProjectionUnavailable
	}
	result := &CatalogSource{authority: authority, subjects: make(map[ProjectionKey]catalogEntry, len(entityIDs))}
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
		result.subjects[key] = catalogEntry{entityID: entityID, candidates: slices.Clone(subject.Candidates)}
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
	desired := Desired{Key: key, EntityID: entry.entityID}
	for _, selector := range entry.candidates {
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

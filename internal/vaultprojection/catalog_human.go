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

// HumanCatalogOrder keeps the preceding roster for scheduling only.
type HumanCatalogOrder struct {
	scopes map[ProjectionKey][]vaultgrant.ProjectionIntentEnrollment
}

// PrioritizeNewHumanScopes marks subjects whose enrolled scopes changed. Every
// subject still goes through the same complete reconciliation and revocation checks.
func (s *CatalogSource) PrioritizeNewHumanScopes(previous *HumanCatalogOrder) {
	if previous == nil || s.humanVaultClient == "" {
		return
	}
	current := make(map[ProjectionKey][]vaultgrant.ProjectionIntentEnrollment, len(s.subjects))
	s.changedHumans = make(map[ProjectionKey]bool)
	for key, entry := range s.subjects {
		current[key] = entry.pendingEnrollments
		if previous.scopes != nil && !slices.Equal(previous.scopes[key], entry.pendingEnrollments) {
			s.changedHumans[key] = true
		}
	}
	previous.scopes = current
}

func (s *CatalogSource) orderChangedHumanSubjects(keys []ProjectionKey) {
	if len(s.changedHumans) == 0 {
		return
	}
	slices.SortStableFunc(keys, func(a, b ProjectionKey) int {
		switch {
		case s.changedHumans[a] == s.changedHumans[b]:
			return 0
		case s.changedHumans[a]:
			return -1
		default:
			return 1
		}
	})
}

// NewHumanCatalogSource reads one complete inventory before a pass can change
// policies. Retained enrollments continue to produce an explicit empty policy
// after their last authorized candidate disappears.
func NewHumanCatalogSource(ctx context.Context, config Config, primary, vaultClient string, list vaultgrant.HumanProjectionSource,
	authority vaultgrant.ProjectionCandidateSource, pending vaultgrant.PendingProjectionSource, published vaultgrant.PublishedProjectionSource,
) (*CatalogSource, error) {
	if ctx == nil || ctx.Err() != nil || !config.HumanPolicies || !jwsv1.ValidID(primary) || !jwsv1.ValidID(vaultClient) || primary == vaultClient ||
		list == nil || authority == nil || pending == nil || published == nil {
		return nil, ErrProjectionUnavailable
	}
	if !jwsv1.ValidID(config.InstallationID) || !journalDigestPattern.MatchString(config.ProfileDigest) {
		return nil, ErrProjectionUnavailable
	}
	catalog := &CatalogSource{
		authority: authority, discovery: pending, published: published, primaryMount: config.Endpoint.KVMount,
		subjects: make(map[ProjectionKey]catalogEntry), humanVaultClient: vaultClient,
	}
	request := vaultgrant.HumanProjectionRequest{InstallationID: config.InstallationID, ProfileDigest: config.ProfileDigest}
	for {
		attempt, err := uuid.NewRandom()
		if err != nil {
			return nil, ErrProjectionUnavailable
		}
		request.AttemptID = attempt.String()
		page, err := list.ReadHumanProjectionPage(ctx, request)
		if err != nil || ctx.Err() != nil || page == nil || !page.Matches(request.After, primary) {
			return nil, errHumanProjectionScopesUnavailable
		}
		for _, scope := range page.Enrollments {
			key := ProjectionKey{InstallationID: config.InstallationID, ProfileDigest: config.ProfileDigest, SubjectID: scope.SubjectID}
			if OpenBaoHumanPolicyName(key.InstallationID, key.SubjectID) == "" {
				return nil, ErrProjectionUnavailable
			}
			entry, exists := catalog.subjects[key]
			if !exists {
				catalog.keys = append(catalog.keys, key)
			}
			entry.pendingEnrollments = append(entry.pendingEnrollments, scope)
			entry.publishedEnrollments = entry.pendingEnrollments
			catalog.subjects[key] = entry
		}
		if page.Next == nil {
			break
		}
		request.After = page.Next
	}
	slices.SortFunc(catalog.keys, func(a, b ProjectionKey) int { return strings.Compare(a.SubjectID, b.SubjectID) })
	return catalog, nil
}

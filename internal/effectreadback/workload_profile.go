// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"context"
	"errors"
	"slices"
	"strconv"

	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const workloadProfileKind = "workload_profile"

type workloadProfileSelector struct {
	ComponentID string `json:"componentId"`
	ProfileID   string `json:"profileId"`
}

type workloadProfileKey struct {
	target   store.FenceTarget
	selector workloadProfileSelector
}

// The status credential can read this projection. Render metadata has its
// own kind and credential.
type workloadProfileData struct {
	ProfileID         string                     `json:"profileId"`
	ClusterID         string                     `json:"clusterId"`
	NamespaceUID      string                     `json:"namespaceUid"`
	ServiceAccountUID string                     `json:"serviceAccountUid"`
	VaultAuthMount    string                     `json:"vaultAuthMount,omitempty"`
	VaultRole         string                     `json:"vaultRole,omitempty"`
	VaultAudience     string                     `json:"vaultAudience"`
	ACLDigest         string                     `json:"aclDigest"`
	LaunchPlanDigest  string                     `json:"launchPlanDigest"`
	ProfileDigest     string                     `json:"profileDigest"`
	Bindings          []bindingData              `json:"bindings"`
	DirectDelivery    *directWorkloadProfileData `json:"directDelivery,omitempty"`
}

type directWorkloadProfileData struct {
	MaterialDigest          string `json:"materialDigest"`
	SubjectTokenAudience    string `json:"subjectTokenAudience"`
	FederationTokenAudience string `json:"federationTokenAudience,omitempty"`
}

type workloadProfileEvidence struct {
	clusterID, namespaceUID, launchPlanDigest, profileDigest string
	bindings                                                 []statusevidence.Binding
}

func corroborateWorkloadProfiles(ctx context.Context, owner *ownerConnection, scope wireScope, items []placedItem, rows []statusevidence.ReadEvidence) error {
	profiles := make(map[workloadProfileKey]*workloadProfileEvidence)
	var keys []workloadProfileKey
	for _, item := range items {
		row := rows[item.index]
		if row.Result != statusevidence.Confirmed {
			continue
		}
		for _, instance := range row.Instances {
			key, required := workloadProfileKeyFor(scope, item, instance)
			if _, known := profiles[key]; required && !known {
				profiles[key] = nil
				keys = append(keys, key)
			}
		}
	}
	if len(keys) == 0 {
		return nil
	}
	for batch := range slices.Chunk(keys, maxBatchItems) {
		if err := readWorkloadProfiles(ctx, owner, scope, batch, profiles); err != nil {
			return err
		}
	}
	for _, item := range items {
		row := &rows[item.index]
		if row.Result != statusevidence.Confirmed {
			continue
		}
		for i := range row.Instances {
			instance := &row.Instances[i]
			key, required := workloadProfileKeyFor(scope, item, *instance)
			if !required {
				continue
			}
			profile := profiles[key]
			if !profile.matches(*instance) {
				*row = statusevidence.ReadEvidence{
					ID: row.ID, Kind: row.Kind, Target: row.Target, Result: statusevidence.MissingOrMismatch,
				}
				break
			}
			instance.ProfileDigest = profile.profileDigest
		}
	}
	return nil
}

func workloadProfileKeyFor(scope wireScope, item placedItem, instance statusevidence.Instance) (workloadProfileKey, bool) {
	// An instance with bindings already needs a profile ID at wire decode.
	// Historical instances keep their owner's recorded facts. The report's
	// inventory and placement only select the profile for this exact scope.
	if !instance.Ready || instance.ProfileID == "" || instance.Generation != int64(scope.AssignmentGeneration) || instance.Revision != int64(scope.SpecRevision) {
		return workloadProfileKey{}, false
	}
	return workloadProfileKey{
		target: item.wire.Target,
		selector: workloadProfileSelector{
			ComponentID: item.input.ComponentID, ProfileID: instance.ProfileID,
		},
	}, true
}

func readWorkloadProfiles(ctx context.Context, owner *ownerConnection, scope wireScope, keys []workloadProfileKey, profiles map[workloadProfileKey]*workloadProfileEvidence) error {
	items := make([]wireItem, len(keys))
	wanted := make(map[string]workloadProfileKey, len(keys))
	for i, key := range keys {
		id := "p" + strconv.Itoa(i+1)
		items[i] = wireItem{ItemID: id, Target: key.target, Kind: workloadProfileKind, Selector: key.selector}
		wanted[id] = key
	}
	packet, raw, err := readOwnerItems(ctx, owner, scope, items)
	if err == nil {
		return applyWorkloadProfileResponse(raw, packet, wanted, profiles)
	}
	if !errors.Is(err, errOwnerResponseLimit) || len(keys) < 2 {
		return err
	}
	middle := len(keys) / 2
	if err := readWorkloadProfiles(ctx, owner, scope, keys[:middle], profiles); err != nil {
		return err
	}
	return readWorkloadProfiles(ctx, owner, scope, keys[middle:], profiles)
}

func applyWorkloadProfileResponse(raw []byte, packet wireRequest, wanted map[string]workloadProfileKey, profiles map[workloadProfileKey]*workloadProfileEvidence) error {
	reply, err := decodeResponse(raw, packet)
	if err != nil {
		return err
	}
	for _, result := range reply.Results {
		key, known := wanted[result.ItemID]
		if !known || result.Kind != workloadProfileKind || result.Target != key.target {
			return errMalformedEvidence
		}
		delete(wanted, result.ItemID)
		switch result.Result {
		case statusevidence.Confirmed:
			profile, err := decodeWorkloadProfile(result.Value, key.selector.ProfileID)
			if err != nil {
				return err
			}
			profiles[key] = profile
		case statusevidence.MissingOrMismatch:
			if result.Value != nil {
				return errMalformedEvidence
			}
		case statusevidence.Unavailable:
			if result.Value != nil {
				return errMalformedEvidence
			}
			return errOwnerUnavailable
		default:
			return errMalformedEvidence
		}
	}
	return nil
}

func decodeWorkloadProfile(value *wireValue, profileID string) (*workloadProfileEvidence, error) {
	if value == nil || !wireIDPattern.MatchString(value.SnapshotID) || value.MeasuredAt.IsZero() ||
		value.ReadAt.Before(value.MeasuredAt.Time) || value.ValidFrom != nil || value.ValidThrough != nil {
		return nil, errMalformedEvidence
	}
	var data workloadProfileData
	if decodeObject(value.Data, &data) != nil || data.ProfileID != profileID ||
		!referencePattern.MatchString(data.ClusterID) || !referencePattern.MatchString(data.NamespaceUID) ||
		!referencePattern.MatchString(data.ServiceAccountUID) || !validProviderStrings(data.VaultAudience) ||
		!data.validDelivery() ||
		!wireDigestPattern.MatchString(data.ACLDigest) || !wireDigestPattern.MatchString(data.ProfileDigest) ||
		!wireDigestPattern.MatchString(data.LaunchPlanDigest) || data.Bindings == nil {
		return nil, errMalformedEvidence
	}
	bindings, err := bindingEvidence(data.Bindings)
	if err != nil {
		return nil, errMalformedEvidence
	}
	return &workloadProfileEvidence{
		clusterID: data.ClusterID, namespaceUID: data.NamespaceUID, launchPlanDigest: data.LaunchPlanDigest,
		profileDigest: data.ProfileDigest, bindings: bindings,
	}, nil
}

func (p *workloadProfileData) validDelivery() bool {
	direct := p.DirectDelivery
	if direct == nil {
		return literalVaultPath(p.VaultAuthMount, 255) && referencePattern.MatchString(p.VaultRole)
	}
	return p.VaultAuthMount == "" && p.VaultRole == "" &&
		workloaddelivery.ValidMaterialDigest(direct.MaterialDigest) &&
		validDirectTokenAudiences(direct.SubjectTokenAudience, direct.FederationTokenAudience, p.VaultAudience)
}

func (p *workloadProfileEvidence) matches(instance statusevidence.Instance) bool {
	// The independently observed direct launch digest binds the delivery mode.
	if p == nil || p.clusterID != instance.Backend.ClusterID || p.namespaceUID != instance.Backend.NamespaceUID ||
		p.launchPlanDigest != instance.LaunchPlanDigest || len(p.bindings) != len(instance.Bindings) {
		return false
	}
	for _, binding := range instance.Bindings {
		if !slices.Contains(p.bindings, binding) {
			return false
		}
	}
	return true
}

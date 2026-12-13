// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"strings"
	"testing"
)

func TestLoadWorkloadProfileProposalEnrollment(t *testing.T) {
	fence := ReadOwner{Origin: "https://effect.test:9443", PeerURI: "spiffe://iori.test/effect"}
	target := scopedObservationTarget{
		AccountID: "account", ProjectID: "project", ApplicationID: "iap-1234567890abcdef0",
		EnvironmentID: "ien-1234567890abcdef0", WorkloadTargetID: "pods", ComponentID: "web",
	}
	makeConfig := func() workloadPlanOwnerConfiguration {
		return workloadPlanOwnerConfiguration{
			ScopedObservation: &scopedWorkloadPlanConfig{
				Target: target, ProjectionMetadata: &scopedWorkloadPlanProjectionMetadataConfig{Effect: fence},
			},
			FenceOwners: map[string]ReadOwner{target.WorkloadTargetID: fence},
			DirectMaterials: map[string]workloadPlanMaterialAuthority{
				target.WorkloadTargetID: {ProtectedOwnerOrigin: "https://protected.test"},
			},
			ProfileProposalReaders: []profileProposalReaderConfig{{
				PeerURI: "spiffe://iori.test/metadata/corroborator", PeerKeySHA256: strings.Repeat("af", 32),
				AccountID: target.AccountID, ProjectID: target.ProjectID, ApplicationID: target.ApplicationID,
				EnvironmentID: target.EnvironmentID, TargetID: target.WorkloadTargetID,
				ComponentID: target.ComponentID, ProfileID: "profile-1",
			}},
		}
	}
	config := makeConfig()
	if enrolled, err := config.loadProfileProposalReaders(); err != nil || len(enrolled) != 1 ||
		enrolled[0].PeerURI != config.ProfileProposalReaders[0].PeerURI ||
		enrolled[0].EnvironmentID != target.EnvironmentID || enrolled[0].ProfileID != "profile-1" {
		t.Fatalf("exact enrollment rejected: %+v (%v)", enrolled, err)
	}
	for _, tc := range []struct {
		name string
		edit func(*workloadPlanOwnerConfiguration)
	}{
		{"no signed lane", func(c *workloadPlanOwnerConfiguration) { c.ScopedObservation.ProjectionMetadata = nil }},
		{"environment mismatch", func(c *workloadPlanOwnerConfiguration) { c.ProfileProposalReaders[0].EnvironmentID = "wrong" }},
		{"component mismatch", func(c *workloadPlanOwnerConfiguration) { c.ProfileProposalReaders[0].ComponentID = "wrong" }},
		{"different Effect origin", func(c *workloadPlanOwnerConfiguration) {
			c.ScopedObservation.ProjectionMetadata.Effect.Origin = "https://different.test"
		}},
		{"different Effect peer", func(c *workloadPlanOwnerConfiguration) {
			c.ScopedObservation.ProjectionMetadata.Effect.PeerURI = "spiffe://iori.test/different"
		}},
		{"unprotected material", func(c *workloadPlanOwnerConfiguration) { c.DirectMaterials = nil }},
		{"zero key pin", func(c *workloadPlanOwnerConfiguration) {
			c.ProfileProposalReaders[0].PeerKeySHA256 = strings.Repeat("00", 32)
		}},
		{"multiple corroborators", func(c *workloadPlanOwnerConfiguration) {
			c.ProfileProposalReaders = append(c.ProfileProposalReaders, c.ProfileProposalReaders[0])
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := makeConfig()
			tc.edit(&config)
			if grants, err := config.loadProfileProposalReaders(); err == nil || len(grants) != 0 {
				t.Fatalf("invalid enrollment admitted: %+v (%v)", grants, err)
			}
		})
	}
}

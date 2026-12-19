// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package deploymentrender

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/registry"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// LaunchPlanDigest is the v1 approval digest. It hashes the RFC 8785 object
// below, including the OCI index reference when used, the selected manifest,
// config, carrier image, literal argv and the private render set sorted by slot.
// The declaration coordinates and the Vault access profile are bound by the
// approved WorkloadPlan record.
func LaunchPlanDigest(image registry.LaunchImage, carrierImage string, render []effectreadback.WorkloadRenderBinding, argv []string) (string, error) {
	return launchPlanDigest(image, carrierImage, render, argv, "", nil)
}

// DirectLaunchPlanDigest binds the direct Kaname JWT delivery mode to the v1
// launch. The approved workload plan binds the material digest separately,
// since the delivery configuration itself contains this launch digest.
func DirectLaunchPlanDigest(image registry.LaunchImage, carrierImage string, render []effectreadback.WorkloadRenderBinding, argv []string) (string, error) {
	return launchPlanDigest(image, carrierImage, render, argv, workloaddelivery.ModeKanameJWT, nil)
}

// FederatedLaunchPlanDigest binds the native federation input and both other
// audiences to the launch. The material digest is verified separately since
// the private delivery configuration itself contains this launch digest.
func FederatedLaunchPlanDigest(image registry.LaunchImage, carrierImage string, render []effectreadback.WorkloadRenderBinding,
	argv []string, direct effectreadback.DirectDeliveryPlan, vaultAudience string,
) (string, error) {
	if !workloaddelivery.ValidFederatedAudiences(direct.SubjectTokenAudience, direct.FederationTokenAudience, vaultAudience) {
		return "", registry.ErrInvalidLaunch
	}
	audiences := &launchAudiences{
		SubjectTokenAudience: direct.SubjectTokenAudience, FederationTokenAudience: direct.FederationTokenAudience, VaultAudience: vaultAudience,
	}
	return launchPlanDigest(image, carrierImage, render, argv, workloaddelivery.ModeKanameJWT, audiences)
}

type launchAudiences struct {
	SubjectTokenAudience    string `json:"subjectTokenAudience"`
	FederationTokenAudience string `json:"federationTokenAudience"`
	VaultAudience           string `json:"vaultAudience"`
}

func launchPlanDigest(image registry.LaunchImage, carrierImage string, render []effectreadback.WorkloadRenderBinding,
	argv []string, mode string, audiences *launchAudiences,
) (string, error) {
	if !validImageReference(image.Reference) ||
		image.Platform != platform || !sha256Value.MatchString(image.ManifestDigest) ||
		!sha256Value.MatchString(image.ConfigDigest) || len(argv) == 0 || argv[0] == "" {
		return "", registry.ErrInvalidLaunch
	}
	if !validImageReference(carrierImage) {
		return "", registry.ErrInvalidLaunch
	}
	for _, value := range argv {
		if !utf8.ValidString(value) || strings.ContainsRune(value, 0) {
			return "", registry.ErrInvalidLaunch
		}
	}
	entries := append([]effectreadback.WorkloadRenderBinding{}, render...)
	slices.SortFunc(entries, compareRenderSlot)
	for i, entry := range entries {
		if entry.Slot == "" || (i > 0 && entries[i-1].Slot == entry.Slot) || entry.EnvName != entry.Slot ||
			!utf8.ValidString(entry.Slot) || !utf8.ValidString(entry.Key) || !utf8.ValidString(entry.FileName) || !utf8.ValidString(entry.VaultDataPath) ||
			entry.VaultKVVersion <= 0 || (entry.DatabaseBindingDigest != "" && !workloaddelivery.ValidMaterialDigest(entry.DatabaseBindingDigest)) {
			return "", registry.ErrInvalidLaunch
		}
	}
	raw, err := json.Marshal(struct {
		Version           int                                    `json:"version"`
		ImageReference    string                                 `json:"imageReference"`
		Platform          string                                 `json:"platform"`
		ManifestDigest    string                                 `json:"manifestDigest"`
		ConfigDigest      string                                 `json:"configDigest"`
		CarrierImage      string                                 `json:"carrierImage"`
		Argv              []string                               `json:"argv"`
		Render            []effectreadback.WorkloadRenderBinding `json:"render"`
		DeliveryMode      string                                 `json:"deliveryMode,omitempty"`
		DeliveryAudiences *launchAudiences                       `json:"deliveryAudiences,omitempty"`
	}{1, image.Reference, image.Platform, image.ManifestDigest, image.ConfigDigest, carrierImage, argv, entries, mode, audiences})
	if err != nil {
		return "", err
	}
	canonical, err := jcs.Transform(raw)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(canonical)), nil
}

func renderBindings(declaration []*ioriv1.EnvBinding, plan *effectreadback.WorkloadPlan) ([]effectreadback.WorkloadRenderBinding, error) {
	if len(plan.Bindings) != len(declaration) || len(plan.Render) != len(declaration) {
		return nil, denied("approved binding set differs from the declared binding set")
	}
	approved := make(map[string]statusevidence.Binding, len(plan.Bindings))
	for _, binding := range plan.Bindings {
		if _, duplicate := approved[binding.Slot]; duplicate {
			return nil, denied("duplicate approved binding slot")
		}
		approved[binding.Slot] = binding
	}
	physical := make(map[string]effectreadback.WorkloadRenderBinding, len(plan.Render))
	files := make(map[string]bool, len(plan.Render))
	for _, entry := range plan.Render {
		_, duplicate := physical[entry.Slot]
		if duplicate || files[entry.FileName] || !identifier.MatchString(entry.FileName) || !validVaultPath(entry.VaultDataPath, 2048) ||
			!strings.Contains(entry.VaultDataPath, "/data/") || entry.VaultKVVersion <= 0 {
			return nil, denied("approved Vault path, KV version or binding file is outside the supported render profile")
		}
		files[entry.FileName] = true
		physical[entry.Slot] = entry
	}
	for _, declared := range declaration {
		slot := declared.GetEnvName()
		binding, approvedSlot := approved[slot]
		entry, renderSlot := physical[slot]
		if !approvedSlot || !renderSlot || binding.Kind != declared.GetKind() || binding.ID != declared.GetRef().GetId() ||
			binding.Version != declared.GetRef().GetVersion() || entry.EnvName != slot || entry.Key != declared.GetKey() {
			return nil, denied("approved kind, version, key or environment slot differs from the declaration")
		}
		if binding.Kind == "database" {
			if !workloaddelivery.ValidMaterialDigest(entry.DatabaseBindingDigest) {
				return nil, denied("approved database binding requires a pinned owner mapping")
			}
		} else if entry.VaultKVVersion != 1 || entry.DatabaseBindingDigest != "" {
			return nil, denied("approved Iori-managed Vault path must use KV version 1 and omit the database binding digest")
		}
		delete(approved, slot)
	}
	entries := slices.Clone(plan.Render)
	slices.SortFunc(entries, compareRenderSlot)
	return entries, nil
}

func compareRenderSlot(left, right effectreadback.WorkloadRenderBinding) int {
	return cmp.Compare(left.Slot, right.Slot)
}

func validVaultPath(value string, limit int) bool {
	if len(value) > limit {
		return false
	}
	for part := range strings.SplitSeq(value, "/") {
		if !identifier.MatchString(part) {
			return false
		}
	}
	return true
}

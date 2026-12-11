// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"github.com/gowebpki/jcs"
)

// MaxFenceTargets is the maximum inventory size of an assignment generation.
const MaxFenceTargets = 256

var fenceTargetIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)

// CompareFenceTargets orders targets by kind and then by target ID.
func CompareFenceTargets(a, b FenceTarget) int {
	if order := strings.Compare(a.Kind, b.Kind); order != 0 {
		return order
	}
	return strings.Compare(a.TargetID, b.TargetID)
}

// CanonicalFenceTargets returns the sorted assignment inventory and its JCS digest.
func CanonicalFenceTargets(input []FenceTarget) ([]FenceTarget, string, bool) {
	if len(input) == 0 || len(input) > MaxFenceTargets {
		return nil, "", false
	}
	targets, ok := SortedFenceTargets(input)
	if !ok {
		return nil, "", false
	}
	raw, err := json.Marshal(targets)
	if err != nil {
		return nil, "", false
	}
	canonical, err := jcs.Transform(raw)
	if err != nil {
		return nil, "", false
	}
	digest := sha256.Sum256(canonical)
	return targets, "sha256:" + hex.EncodeToString(digest[:]), true
}

// SortedFenceTargets validates and sorts a copy of the supplied inventory.
// A present empty inventory is valid for plan reevaluation.
func SortedFenceTargets(input []FenceTarget) ([]FenceTarget, bool) {
	if input == nil {
		return nil, false
	}
	targets := slices.Clone(input)
	slices.SortFunc(targets, CompareFenceTargets)
	for i, target := range targets {
		switch target.Kind {
		case "workloads", "routes", "jobs":
		default:
			return nil, false
		}
		if !fenceTargetIDPattern.MatchString(target.TargetID) || (i > 0 && targets[i-1] == target) {
			return nil, false
		}
	}
	return targets, true
}

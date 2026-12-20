// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"maps"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/spec"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// InitialJobComponent returns the single ordinary Job in an accepted, canonical
// declaration. The Job-only placement cannot own deployments, routes or DB orders.
func InitialJobComponent(saved *Snapshot) string {
	if saved == nil || saved.Revision <= 0 {
		return ""
	}
	var declaration ioriv1.ApplicationSpec
	if err := protojson.Unmarshal(saved.Spec, &declaration); err != nil ||
		len(declaration.Components) != 1 || declaration.Components[0].GetKind() != "job" || len(declaration.DatabaseRequests) != 0 {
		return ""
	}
	normalized, err := spec.NormalizeV1(&declaration, saved.NormalizationVersion)
	if err != nil || normalized.Digest != saved.Digest || !proto.Equal(normalized.Spec, &declaration) ||
		!maps.Equal(normalized.ComponentFingerprints, saved.ComponentFingerprints) {
		return ""
	}
	return declaration.Components[0].GetComponentId()
}

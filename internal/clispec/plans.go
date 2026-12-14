// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package clispec applies the versioned client rules for rollback and promotion.
package clispec

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/spec"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// RollbackRuleVersion is persisted with a rollback intent.
const RollbackRuleVersion = 1

const maxComponents = 32

var componentID = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// Rollback restores the selected web and worker definitions with the Job
// definitions and run keys from the exact base revision.
func Rollback(historical, base *ioriv1.ApplicationSpec, version int) (*ioriv1.ApplicationSpec, error) {
	if version != RollbackRuleVersion {
		return nil, errors.New("unsupported Iori rollback rule version")
	}
	if err := validateComponents(historical); err != nil {
		return nil, err
	}
	if err := validateComponents(base); err != nil {
		return nil, err
	}
	components := make([]*ioriv1.ComponentSpec, 0, len(historical.Components)+len(base.Components))
	selected := make(map[string]bool, len(historical.Components))
	for _, item := range historical.Components {
		if item.GetKind() != "job" {
			selected[item.GetComponentId()] = true
			components = append(components, proto.CloneOf(item))
		}
	}
	for _, item := range base.Components {
		if item.GetKind() != "job" {
			continue
		}
		if selected[item.GetComponentId()] {
			return nil, fmt.Errorf("rollback component %q conflicts with a current Job", item.GetComponentId())
		}
		components = append(components, proto.CloneOf(item))
	}
	if len(components) == 0 || len(components) > maxComponents {
		return nil, fmt.Errorf("rollback produces %d components, allowed 1 to %d", len(components), maxComponents)
	}
	slices.SortFunc(components, func(a, b *ioriv1.ComponentSpec) int {
		return strings.Compare(a.GetComponentId(), b.GetComponentId())
	})
	// Database requests describe durable resources of the target environment.
	// Keep the current requests when restoring earlier workload definitions.
	result := proto.CloneOf(base)
	result.Components = components
	return result, nil
}

// CheckPromotion compares the long-lived component set of a confirmed source
// revision and the declaration proposed for a different environment.
func CheckPromotion(source, target *ioriv1.ApplicationSpec) error {
	from, err := longLivedComponents(source)
	if err != nil {
		return err
	}
	to, err := longLivedComponents(target)
	if err != nil {
		return err
	}
	if len(from) != len(to) {
		return errors.New("source and target have different long-lived component sets")
	}
	for _, item := range source.Components {
		id := item.GetComponentId()
		if item.GetKind() != "job" && from[id] != to[id] {
			return fmt.Errorf("promotion component %q differs in kind or image digest", id)
		}
	}
	return nil
}

type componentIdentity struct{ kind, digest string }

func longLivedComponents(value *ioriv1.ApplicationSpec) (map[string]componentIdentity, error) {
	if err := validateComponents(value); err != nil {
		return nil, err
	}
	result := make(map[string]componentIdentity, len(value.Components))
	for _, item := range value.Components {
		if item.GetKind() == "job" {
			continue
		}
		image, err := spec.ParseImage(item.GetImage())
		if err != nil {
			return nil, fmt.Errorf("promotion component %q needs a digest-pinned image", item.GetComponentId())
		}
		result[item.GetComponentId()] = componentIdentity{item.GetKind(), image.Digest}
	}
	return result, nil
}

func validateComponents(value *ioriv1.ApplicationSpec) error {
	schema := value.GetSchemaVersion()
	if (schema != "1" && schema != "2") || len(value.GetComponents()) == 0 || len(value.GetComponents()) > maxComponents {
		return errors.New("invalid Iori application specification")
	}
	ids := make(map[string]bool, len(value.Components))
	for _, item := range value.Components {
		id := item.GetComponentId()
		if !componentID.MatchString(id) {
			return errors.New("invalid Iori component ID")
		}
		if ids[id] {
			return fmt.Errorf("duplicate Iori component %q", id)
		}
		ids[id] = true
		switch item.GetKind() {
		case "web", "worker", "job":
		default:
			return fmt.Errorf("unsupported kind for Iori component %q", id)
		}
	}
	return nil
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package spec

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

var (
	envNamePattern  = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)
	secretIDPattern = regexp.MustCompile(`^ise-[0-9a-hjkmnp-tv-z]{17}$`)
	configIDPattern = regexp.MustCompile(`^icf-[0-9a-hjkmnp-tv-z]{17}$`)
)

func normalizeBindings(bindings []*ioriv1.EnvBinding, field string) error {
	if len(bindings) > 32 {
		return invalid(field, "provide at most 32 bindings")
	}
	seen := make(map[string]struct{}, len(bindings))
	for i, binding := range bindings {
		item := fmt.Sprintf("%s/%d", field, i)
		if err := validateBinding(binding, item); err != nil {
			return err
		}
		if _, found := seen[binding.EnvName]; found {
			return &Violation{
				Field:       item + "/envName",
				Reason:      "DUPLICATE",
				Description: "bind the environment variable only once per component",
			}
		}
		seen[binding.EnvName] = struct{}{}
	}
	slices.SortFunc(bindings, func(a, b *ioriv1.EnvBinding) int {
		return strings.Compare(a.EnvName, b.EnvName)
	})
	return nil
}

func validateBinding(binding *ioriv1.EnvBinding, field string) error {
	var idPattern *regexp.Regexp
	switch binding.GetKind() {
	case "secret":
		idPattern = secretIDPattern
	case "config":
		idPattern = configIDPattern
	case "database":
		idPattern = opaquePattern
	default:
		return invalid(field+"/kind", "use secret, config or database")
	}
	if !envNamePattern.MatchString(binding.EnvName) {
		return invalid(field+"/envName", "use a valid environment variable name")
	}
	if binding.EnvName == "DATABASE_URL" && binding.Kind == "config" {
		return invalid(field+"/kind", "use a secret or database binding for DATABASE_URL")
	}
	if binding.Ref == nil {
		return invalid(field+"/ref", "provide an exact binding reference")
	}
	if !idPattern.MatchString(binding.Ref.Id) {
		return invalid(field+"/ref/id", "use a valid ID for this binding kind")
	}
	if binding.Kind == "database" {
		if !opaquePattern.MatchString(binding.Ref.Version) {
			return invalid(field+"/ref/version", "use a valid database version")
		}
	} else {
		version, err := strconv.ParseInt(binding.Ref.Version, 10, 64)
		if err != nil || version <= 0 || strconv.FormatInt(version, 10) != binding.Ref.Version {
			return invalid(field+"/ref/version", "use a positive decimal Vault version without leading zeros")
		}
	}
	if !opaquePattern.MatchString(binding.Key) {
		return invalid(field+"/key", "use a valid binding key")
	}
	return nil
}

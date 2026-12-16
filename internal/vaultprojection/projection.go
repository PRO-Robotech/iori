// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package vaultprojection owns the metadata-only projection of IAM permissions
// into Vault policies for an installed identity or a federated workload key.
package vaultprojection

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// PolicyName is the stable Vault policy slot for one subject in one installed
// OAuth profile. The policy may contain exact grants from different accounts.
func PolicyName(key ProjectionKey) string {
	if !key.Valid() {
		return ""
	}
	return fmt.Sprintf("iori-prj-v1-%x", sha256.Sum256([]byte(strings.Join([]string{
		key.InstallationID, key.ProfileDigest, key.SubjectID,
	}, "\x00"))))
}

const (
	workloadPolicyPrefix = "iori-workload-v1-"
	emptyWorkloadPolicy  = `{"path":{}}`
)

func workloadPolicyName(clientID string) string {
	if !ids.IsValid(clientID, "soc") {
		return ""
	}
	return workloadPolicyPrefix + clientID
}

// validWorkloadClients accepts just one enrolled key per subject and never
// allows two subjects to resolve to the same native policy.
func validWorkloadClients(clients map[string]string) bool {
	seen := make(map[string]bool, len(clients))
	for subject, client := range clients {
		if !validWorkloadClient(subject, client) || seen[client] {
			return false
		}
		seen[client] = true
	}
	return true
}

func validWorkloadClient(subject, client string) bool {
	id, ok := strings.CutPrefix(subject, "service_account:")
	return ok && ids.IsValid(id, "sva") && workloadPolicyName(client) != ""
}

func validRetiredWorkloadClients(current map[string]string, retired map[string][]string) bool {
	seen := make(map[string]bool, len(current))
	for _, client := range current {
		seen[client] = true
	}
	for subject, clients := range retired {
		if current[subject] == "" || !slices.IsSorted(clients) {
			return false
		}
		for _, client := range clients {
			if !validWorkloadClient(subject, client) || seen[client] {
				return false
			}
			seen[client] = true
		}
	}
	return true
}

// Desired is a complete, authoritative snapshot for a subject. An empty Rules
// slice is an explicit revocation of every rule. Read errors belong to the
// source's error return, never to an empty snapshot.
type Desired struct {
	Key              ProjectionKey
	EntityID         string
	HumanPolicy      bool
	WorkloadClientID string
	Rules            []vaultgrant.ACLProfile
	// RetiredWorkloadClientIDs is the sorted, authoritative list of earlier keys.
	RetiredWorkloadClientIDs []string
}

type policyRule struct {
	Capabilities []string `json:"capabilities"`
}

type aclPolicy struct {
	Paths map[string]policyRule `json:"path"`
}

type compiledProjection struct {
	digest string
	policy string
}

func compileProjection(desired Desired, mount string, databaseMounts ...string) (compiledProjection, bool) {
	workload := desired.WorkloadClientID != ""
	if !desired.Key.Valid() {
		return compiledProjection{}, false
	}
	switch {
	case desired.HumanPolicy:
		if workload || desired.EntityID != "" || OpenBaoHumanPolicyName(desired.Key.InstallationID, desired.Key.SubjectID) == "" {
			return compiledProjection{}, false
		}
	case workload:
		if desired.EntityID != "" || !validWorkloadClient(desired.Key.SubjectID, desired.WorkloadClientID) {
			return compiledProjection{}, false
		}
	default:
		if !jwsv1.ValidID(desired.EntityID) {
			return compiledProjection{}, false
		}
	}
	acl := aclPolicy{Paths: make(map[string]policyRule)}
	for _, rule := range desired.Rules {
		if !validProjectionRule(mount, databaseMounts, rule) || (workload && !workloadReadRule(mount, rule)) {
			return compiledProjection{}, false
		}
		entry := acl.Paths[rule.Path]
		if !slices.Contains(entry.Capabilities, rule.Capability) {
			entry.Capabilities = append(entry.Capabilities, rule.Capability)
			slices.Sort(entry.Capabilities)
			acl.Paths[rule.Path] = entry
		}
	}
	return encodeProjection(desired.Key, desired.EntityID, desired.WorkloadClientID, desired.HumanPolicy, acl)
}

func encodeProjection(key ProjectionKey, entityID, clientID string, human bool, acl aclPolicy) (compiledProjection, bool) {
	wire, err := canonicalPolicy(acl)
	if err != nil || len(wire) > maxProjectedVaultPolicy {
		return compiledProjection{}, false
	}
	// Bind the complete native policy, canonical Vault identity and install slot.
	// Changing an alias target or reusing policy bytes in another scope changes
	// the applied digest even when the set of paths is unchanged.
	fields := []string{"iori-vault-applied-projection-v1", PolicyName(key), entityID, wire}
	if human {
		fields = []string{"iori-vault-applied-human-projection-v1", key.InstallationID, key.ProfileDigest,
			key.SubjectID, OpenBaoHumanPolicyName(key.InstallationID, key.SubjectID), wire}
	} else if clientID != "" {
		fields = []string{"iori-vault-applied-workload-projection-v1", key.InstallationID, key.ProfileDigest,
			key.SubjectID, workloadPolicyName(clientID), wire}
	}
	preimage := strings.Join(fields, "\x00")
	return compiledProjection{digest: fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(preimage))), policy: wire}, true
}

func workloadReadRule(mount string, rule vaultgrant.ACLProfile) bool {
	return rule.Capability == "read" && !strings.HasPrefix(rule.Path, mount+"/subkeys/")
}

func workloadReadOnlyACL(mount string, acl aclPolicy) bool {
	for path, rule := range acl.Paths {
		if !slices.Equal(rule.Capabilities, []string{"read"}) || !workloadReadRule(mount, vaultgrant.ACLProfile{Path: path, Capability: "read"}) {
			return false
		}
	}
	return true
}

func canonicalPolicy(acl aclPolicy) (string, error) {
	raw, err := json.Marshal(acl)
	if err != nil {
		return "", err
	}
	canonical, err := jcs.Transform(raw)
	return string(canonical), err
}

func decodeNativePolicy(raw, mount string, databaseMounts ...string) (aclPolicy, bool) {
	canonical, err := jcs.Transform([]byte(raw))
	var acl aclPolicy
	if err != nil || !jwsv1.DecodeCanonical(canonical, &acl) || acl.Paths == nil {
		return aclPolicy{}, false
	}
	for path, rule := range acl.Paths {
		if len(rule.Capabilities) == 0 || len(rule.Capabilities) > 2 || !slices.IsSorted(rule.Capabilities) {
			return aclPolicy{}, false
		}
		for i, capability := range rule.Capabilities {
			if !validProjectionRule(mount, databaseMounts, vaultgrant.ACLProfile{Path: path, Capability: capability}) ||
				(i > 0 && capability == rule.Capabilities[i-1]) {
				return aclPolicy{}, false
			}
		}
	}
	return acl, true
}

func validProjectionRule(mount string, databaseMounts []string, rule vaultgrant.ACLProfile) bool {
	return validKVRule(mount, rule) || validDatabaseRule(databaseMounts, rule)
}

func validDatabaseRule(mounts []string, rule vaultgrant.ACLProfile) bool {
	mount, _, found := strings.Cut(rule.Path, "/data/")
	// ACLs cover a literal path. The guarded operation checks the actual version.
	return found && rule.Capability == "read" && slices.Contains(mounts, mount) &&
		(workloaddelivery.Reference{Path: rule.Path, Version: "1"}).Valid()
}

func validKVRule(mount string, rule vaultgrant.ACLProfile) bool {
	relative, ok := strings.CutPrefix(rule.Path, mount+"/")
	if !ok {
		return false
	}
	endpoint, suffix, ok := strings.Cut(relative, "/")
	if !ok || (endpoint != "data" && endpoint != "subkeys") ||
		(rule.Capability != "read" && (rule.Capability != "create" || endpoint != "data")) {
		return false
	}
	segments := strings.Split(suffix, "/")
	if len(segments) != 6 && len(segments) != 8 {
		return false
	}
	if !jwsv1.ValidID(segments[0]) || !jwsv1.ValidID(segments[1]) || !jwsv1.ValidEnvironmentID(segments[2]) ||
		!vaultinput.ValidItemID(segments[3], segments[4]) {
		return false
	}
	version := segments[5]
	if len(segments) == 8 {
		if segments[5] != "retire" || !ids.IsValid(segments[7], "ior") || (endpoint == "data" && rule.Capability != "create") {
			return false
		}
		version = segments[6]
	}
	number, err := strconv.ParseInt(version, 10, 64)
	return err == nil && number > 0 && strconv.FormatInt(number, 10) == version
}

func commonPolicy(actual, desired aclPolicy) aclPolicy {
	common := aclPolicy{Paths: make(map[string]policyRule)}
	for path, entry := range desired.Paths {
		for _, capability := range entry.Capabilities {
			if slices.Contains(actual.Paths[path].Capabilities, capability) {
				kept := common.Paths[path]
				kept.Capabilities = append(kept.Capabilities, capability)
				common.Paths[path] = kept
			}
		}
	}
	return common
}

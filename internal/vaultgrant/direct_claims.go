// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"maps"
	"slices"
	"strings"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

type directGrantClaims struct {
	grantClaims
	Audience             []string     `json:"aud"`
	AuthorizationDetails []pathAccess `json:"authorization_details"`
	ProjectionRevision   string       `json:"projection_revision"`
	ProjectionDigest     string       `json:"projection_digest"`
}

type pathAccess struct {
	Type               string              `json:"type"`
	Path               string              `json:"path"`
	Capabilities       []string            `json:"capabilities"`
	AllowedParameters  map[string][]string `json:"allowed_parameters"`
	RequiredParameters []string            `json:"required_parameters"`
}

func (claims directGrantClaims) authorizes(scope Scope) bool {
	if len(claims.Audience) != 1 || claims.Audience[0] != scope.VaultAudience ||
		!ids.IsValid(claims.JTI, "tok") || len(claims.AuthorizationDetails) != 1 {
		return false
	}
	want, ok := directPathAccess(scope)
	got := claims.AuthorizationDetails[0]
	return ok && got.Type == want.Type && got.Path == want.Path && slices.Equal(got.Capabilities, want.Capabilities) &&
		slices.Equal(got.RequiredParameters, want.RequiredParameters) && maps.EqualFunc(got.AllowedParameters, want.AllowedParameters,
		func(a, b []string) bool { return a != nil && slices.Equal(a, b) })
}

func directPathAccess(scope Scope) (pathAccess, bool) {
	endpoint, capability := "data", "read"
	var grant pathAccess
	switch {
	case scope.Operation == vaultkv.OperationCASCreate && scope.Purpose == vaultkv.PurposeWrite:
		capability = "create"
		grant.AllowedParameters = map[string][]string{"data": {}, "options": {}}
		grant.RequiredParameters = []string{"data", "options"}
	case scope.Operation == vaultkv.OperationDataRead && scope.Purpose == vaultkv.PurposeRead:
		grant.AllowedParameters = map[string][]string{"version": {"1"}}
		grant.RequiredParameters = []string{"version"}
	case scope.Operation == vaultkv.OperationSubkeysRead && (scope.Purpose == vaultkv.PurposeRecover || scope.Purpose == vaultkv.PurposeReference):
		endpoint = "subkeys"
		grant.AllowedParameters = map[string][]string{"version": {"1"}}
		grant.RequiredParameters = []string{"version"}
	default:
		return pathAccess{}, false
	}
	// The direct constraint must name the same literal path as the verified
	// ACL. Vault handles typed write parameters, including CAS, at its boundary.
	mount, matches := strings.CutSuffix(scope.ACL.Path, "/"+endpoint+"/"+scope.VaultPath)
	digest, err := digestScopeObject(scope.ACL)
	if !matches || strings.HasPrefix(mount, "sys/") || strings.HasPrefix(mount, "auth/") || mount == "sys" || mount == "auth" ||
		err != nil || digest != scope.ACLDigest || scope.ACL.Capability != capability {
		return pathAccess{}, false
	}
	for segment := range strings.SplitSeq(scope.ACL.Path, "/") {
		if !scopeMountSegment.MatchString(segment) || strings.HasSuffix(segment, ".") {
			return pathAccess{}, false
		}
	}
	grant.Type, grant.Path, grant.Capabilities = "vault:path_access", scope.ACL.Path, []string{capability}
	return grant, true
}

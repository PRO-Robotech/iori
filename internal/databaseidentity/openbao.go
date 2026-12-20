// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package databaseidentity

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

// OpenBaoParentNamespace is the delegated database administration boundary.
// The installation's primary tenant KV and PKI mounts remain outside it.
const OpenBaoParentNamespace = "iori-databases"

// Native enrollment and the independent reader must agree on the exact
// mounts within a single Environment namespace.
const (
	OpenBaoPrimaryMount     = "iori-kv"
	OpenBaoBindingMount     = "iori-d5-kv"
	OpenBaoBindingAuthMount = "iori-d5-cert"
)

// OpenBaoNamespace derives the physical namespace from the registered parent
// chain. The name is stable across rotations, but cannot establish that this
// is the same native namespace or mount after a deletion and re-creation.
func OpenBaoNamespace(installation, account, project, application, environment string) string {
	if !jwsv1.ValidID(installation) || !jwsv1.ValidID(account) || !jwsv1.ValidID(project) ||
		!jwsv1.ValidApplicationID(application) || !jwsv1.ValidEnvironmentID(environment) {
		return ""
	}
	fields := []string{"iori/database/openbao/namespace/v1", installation, account, project, application, environment}
	digest := sha256.Sum256([]byte(strings.Join(fields, "\x00")))
	return OpenBaoParentNamespace + "/iori-db-" + hex.EncodeToString(digest[:])
}

// OpenBaoEnrollment identifies one externally confirmed incarnation of a
// database binding store. It carries no capability. A consumer must compare
// all three identifiers to fresh provider evidence before using a binding.
type OpenBaoEnrollment struct {
	Generation    string `json:"generation"`
	NamespaceID   string `json:"namespaceId"`
	MountAccessor string `json:"mountAccessor"`
}

func (p OpenBaoEnrollment) Valid() bool {
	return jwsv1.ValidJTI(p.Generation) && jwsv1.ValidID(p.NamespaceID) && p.NamespaceID != "root" &&
		strings.HasPrefix(p.MountAccessor, "kv_") && len(p.MountAccessor) > len("kv_") && jwsv1.ValidID(p.MountAccessor)
}

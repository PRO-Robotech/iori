// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"crypto/sha256"
	"strings"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

// BaoDatabaseMetadataPin is shared by the installation authority and the
// metadata reader. Only a registered v1 subkeys read can select a native
// profile. The reader supplies a fresh challenge when requesting a lease.
func BaoDatabaseMetadataPin(read dborderowner.OpenBaoBindingRead, prefix string, enrollment databaseidentity.OpenBaoEnrollment, server [sha256.Size]byte) (dborderowner.OpenBaoBindingFenceRequest, error) {
	var none dborderowner.OpenBaoBindingFenceRequest
	relative, ok := strings.CutPrefix(prefix, read.Vault.KVMount+"/data/")
	source, match := strings.CutPrefix(read.Path, read.Vault.KVMount+"/subkeys/"+relative+"/")
	if !ok || !match || !enrollment.Valid() || relative == "" {
		return none, dborderowner.ErrInvalid
	}
	name, err := dborderowner.OpenBaoDatabaseMetadataRoleName(read.Scope, enrollment.Generation, source)
	if err != nil {
		return none, dborderowner.ErrInvalid
	}
	pin := dborderowner.OpenBaoBindingFenceRequest{Generation: enrollment.Generation, NamespaceID: enrollment.NamespaceID,
		MountAccessor: enrollment.MountAccessor, ServerSPKISHA256: server,
		Enrollment: dborderowner.OpenBaoBindingFenceEnrollment{
			Enrollment:    dborderowner.OpenBaoBindingIssuerEnrollment{Read: read, Role: name, Policy: name},
			PolicyVersion: databaseBindingPolicyVersion, TokenExplicitMaxTTL: databaseBindingMetadataTTL}}
	if _, err := planDatabaseBindingProbes(read.Scope, read.Vault, prefix, server, pin); err != nil {
		return none, err
	}
	return pin, nil
}

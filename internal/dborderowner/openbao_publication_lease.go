// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

// OpenBaoDatabaseMetadataRoleName is separate from both the initial write
// role and the data reader. It is immutable within an Environment generation.
func OpenBaoDatabaseMetadataRoleName(scope Scope, generation, sourceID string) (string, error) {
	namespace := scope.openBaoNamespace()
	if !scope.valid() || namespace == "" || !jwsv1.ValidJTI(generation) || !databaseidentity.ValidSourceID(sourceID) {
		return "", ErrInvalid
	}
	input := strings.Join([]string{"iori/database/openbao/metadata-role/v1", namespace, generation, sourceID}, "\x00")
	digest := sha256.Sum256([]byte(input))
	return "iori-db-meta-" + hex.EncodeToString(digest[:]), nil
}

// ActivateDatabasePublication atomically enrolls both halves of a new
// publication. Concurrent retries can only reassert the identical pair.
// A legacy fixed generation cannot be extended using this method.
func (m *OpenBaoBindingLeaseManager) ActivateDatabasePublication(ctx context.Context, owner *MetadataReader, key Key,
	signer string, metadata OpenBaoBindingFenceRequest, data OpenBaoDatabaseDataFenceRequest,
) error {
	return m.activateDatabaseData(ctx, owner, key, signer, &metadata, data)
}

type openBaoPublicationLease struct {
	provider [sha256.Size]byte
	metadata openBaoLeaseBinding
}

func sealOpenBaoPublicationLease(metadata OpenBaoBindingFenceRequest, data OpenBaoDatabaseDataFencePin) (openBaoPublicationLease, error) {
	var none openBaoPublicationLease
	expected := data.Enrollment.Enrollment
	role, err := OpenBaoDatabaseMetadataRoleName(data.Scope, expected.Generation, data.Enrollment.SourceID)
	relative, underMount := strings.CutPrefix(data.Path, data.Vault.KVMount+"/data/")
	prefix, exact := strings.CutSuffix(relative, "/"+data.Enrollment.SourceID)
	entry := metadata.Enrollment.Enrollment
	read := OpenBaoBindingRead{Scope: data.Scope, Vault: data.Vault, Path: data.Vault.KVMount + "/subkeys/" + relative, Version: openBaoDatabaseDataVersion}
	if err != nil || !underMount || !exact || prefix == "" || metadata.Challenge != ([sha256.Size]byte{}) ||
		metadata.ServerSPKISHA256 != data.ServerSPKISHA256 || metadata.Generation != expected.Generation ||
		metadata.MountAccessor != expected.MountAccessor || metadata.NamespaceID != expected.NamespaceID ||
		metadata.Enrollment.PolicyVersion != 1 || !metadata.Enrollment.PolicyExpiresAt.IsZero() ||
		metadata.Enrollment.TokenExplicitMaxTTL != OpenBaoScopedBindingMetadataTokenTTL ||
		entry.Read != read || entry.Role != role || entry.Policy != role {
		return none, ErrDenied
	}
	sealed, err := leaseBinding(metadata)
	if err != nil {
		return none, err
	}
	bound, err := json.Marshal(struct {
		Scope      Scope
		Vault      vaultkv.Endpoint
		Prefix     string
		Enrollment databaseidentity.OpenBaoEnrollment
		Server     [sha256.Size]byte
	}{data.Scope, data.Vault, prefix, expected, data.ServerSPKISHA256})
	if err != nil {
		return none, ErrInvalid
	}
	return openBaoPublicationLease{provider: sha256.Sum256(append([]byte("iori/database/openbao/publication-scope/v1\x00"), bound...)), metadata: sealed}, nil
}

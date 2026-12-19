// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package referencemeta

import (
	"strings"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// BindingDigest commits to one logical selector and its durable, scoped
// OpenBao mapping. The caller must also verify ValidForScope against its
// installation and workload scope.
func (binding DatabaseWorkloadBinding) BindingDigest() (string, error) {
	vault := binding.Vault
	origin, err := ioriclient.NormalizeOrigin(vault.Origin)
	if err != nil || origin != vault.Origin || vault.AuthMode != vaultkv.AuthProtectedOAuth || vault.Validate() != nil ||
		!strings.HasPrefix(vault.Namespace, databaseidentity.OpenBaoParentNamespace+"/") ||
		!validDatabaseWorkloadSelector(binding.Selector) || !binding.Enrollment.Valid() ||
		!binding.validForEndpoint(vault, []string{vault.KVMount}) {
		return "", access.ErrUnavailable
	}
	raw, err := encodeDatabaseWorkload(struct {
		Domain         string                             `json:"domain"`
		Selector       DatabaseWorkloadSelector           `json:"selector"`
		Vault          databaseWorkloadVault              `json:"vault"`
		Reference      workloaddelivery.Reference         `json:"reference"`
		SourceRevision string                             `json:"sourceRevision"`
		SourceDigest   string                             `json:"sourceDigest"`
		Enrollment     databaseidentity.OpenBaoEnrollment `json:"enrollment"`
	}{
		Domain: "iori/database-workload-binding/v1", Selector: binding.Selector, Vault: databaseWorkloadVault(vault),
		Reference: binding.Reference, SourceRevision: binding.SourceRevision, SourceDigest: binding.SourceDigest,
		Enrollment: binding.Enrollment,
	})
	if err != nil {
		return "", access.ErrUnavailable
	}
	return databaseWorkloadDigest(raw), nil
}

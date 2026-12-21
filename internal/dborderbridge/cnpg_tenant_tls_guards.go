// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

// ConfirmTenantTLSGuards is available to the protected CNPG reader only.
// A valid CertificateRequest is insufficient if another principal may write
// a replacement Secret. Check the deployed policies and unsliced bindings,
// including the admission defaults of the pinned Kubernetes API.
func (r *CNPGQualificationProfileReader) ConfirmTenantTLSGuards(ctx context.Context) error {
	if r == nil || ctx == nil || r.client == nil || r.config.ServerCA == nil || !r.config.Managed ||
		r.config.ServerCA.IssuerName != "bao-iori-cnpg-tenant-server" ||
		r.config.ServerCA.CASecretWriter.Username != "system:serviceaccount:prt-openbao:openbao-platform-controller" {
		return dborderowner.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, r.config.Timeout)
	defer cancel()
	token, err := r.config.Credentials(ctx)
	if err != nil || ctx.Err() != nil || len(token) > 16<<10 || !qualificationToken.MatchString(token) {
		return dborderowner.ErrUnavailable
	}
	ca := r.config.ServerCA
	sa, err := r.read(ctx, token, qualificationResource{"v1", "ServiceAccount", "serviceaccounts", "prt-openbao", "openbao-platform-controller", ca.CASecretWriter.UID})
	if err != nil {
		return err
	}
	if !qualificationHelmObject(sa, "openbao", "prt-openbao") || !shortLivedQualificationAccount(sa) {
		return dborderowner.ErrDenied
	}
	seen := map[string]bool{sa.Metadata.UID: true, ca.TLSSecretWriter.UID: true, r.config.Namespace.NamespaceUID: true}
	for _, guard := range tenantTLSGuards {
		observed, err := r.read(ctx, token, qualificationResource{qualificationAdmission, "ValidatingAdmissionPolicy", "validatingadmissionpolicies", "", guard.name, ""})
		if err != nil {
			return err
		}
		bound, err := r.read(ctx, token, qualificationResource{qualificationAdmission, "ValidatingAdmissionPolicyBinding", "validatingadmissionpolicybindings", "", guard.name, ""})
		if err != nil {
			return err
		}
		migrating := r.config.Migration != nil && guard.migrationDigest != ""
		for _, obj := range []qualificationObservation{observed, bound} {
			m := obj.Metadata
			if seen[m.UID] || m.Generation < 1 || (!migrating && m.Generation != 1) || m.ResourceVersion == "0" || len(obj.Material) != 1 ||
				!qualificationHelmObject(obj, guard.release, "prt-"+guard.release) {
				return dborderowner.ErrDenied
			}
			seen[m.UID] = true
		}
		if !guard.matches(observed, bound, r.config.Namespace.NamespaceUID, ca.TLSSecretWriter.UID, migrating) {
			return dborderowner.ErrDenied
		}
	}
	if ctx.Err() != nil {
		return dborderowner.ErrUnavailable
	}
	return nil
}

type tenantTLSGuard struct{ name, release, digest, migrationDigest string }

// The profile reader canonicalizes each entire Kubernetes response before
// extracting the spec. Only the two per-installation UIDs may differ here.
var tenantTLSGuards = [...]tenantTLSGuard{
	{"openbao-consumer-cas", "openbao", "09f569dd7c6b439c2ae5af8bf798ceb631bcf9fac1f3f7f0c2d291a75371e5f0", ""},
	{"iori-cnpg-tenant-certificates", "iori", "ef256e136fb759be4c590095555507087c0a485721b500dca1c2a4b220384703",
		"690c86b37979fa141a9476b05ec53d2b40427ba7727a13a0c9ec793d01bf5a58"},
	{"iori-cnpg-tenant-certificaterequests", "iori", "fd4e8af4319c644a3ff59b1567d677a0848cc936ea724fd4c70abb14bfdca038",
		"dcd641e478e1aa7db9d54ad4e6589249bb228bf70e1e2df173c83cb8811ec3cc"},
	{"iori-cnpg-tenant-secrets", "iori", "238639abae51e77e643b11ce7fdf2e1adc0071e8d81b26508bab71e41e704246",
		"10f2710ef9cfef25f8202d75709df58c7505d3cd2c841de4aec91fdae4b9d05e"},
}

func (g tenantTLSGuard) matches(policy, binding qualificationObservation, nsUID, writerUID string, migration bool) bool {
	var status struct {
		ObservedGeneration int64
		TypeChecking       *struct{ ExpressionWarnings []json.RawMessage }
	}
	if json.Unmarshal(policy.Status, &status) != nil || status.ObservedGeneration != policy.Metadata.Generation ||
		status.TypeChecking == nil || len(status.TypeChecking.ExpressionWarnings) != 0 || len(binding.Status) != 0 {
		return false
	}
	want, _ := json.Marshal(map[string]any{"policyName": g.name, "validationActions": []string{"Deny"}})
	if !bytes.Equal(binding.Material["spec"], want) {
		return false
	}
	raw := string(policy.Material["spec"])
	if nsUID == "" || writerUID == "" || nsUID == writerUID || strings.Contains(raw, "__NAMESPACE_UID__") || strings.Contains(raw, "__TLS_WRITER_UID__") {
		return false
	}
	raw = strings.NewReplacer(nsUID, "__NAMESPACE_UID__", writerUID, "__TLS_WRITER_UID__").Replace(raw)
	hash := sha256.Sum256([]byte(raw))
	expected := g.digest
	if migration {
		expected = g.migrationDigest
	}
	return hex.EncodeToString(hash[:]) == expected
}

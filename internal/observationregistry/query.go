// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationregistry

// LookupScopedTenant confirms the Application's reserved Project before
// returning its durable tenant. Environment authorization belongs to Iori API.
func (r *Registry) LookupScopedTenant(accountID, projectID, applicationID string) (Tenant, bool) {
	tenant, ok := r.LookupTenant(accountID, applicationID)
	if !ok || r.data.Tenants[tenantKey(accountID, applicationID)].ProjectID != projectID {
		return Tenant{}, false
	}
	return tenant, true
}

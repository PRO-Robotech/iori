// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationregistry

// LookupScopedTenant resolves the durable tenant for a validated query scope.
// An unreserved pair has no tenant. A reserved pair must match its Project.
func (r *Registry) LookupScopedTenant(accountID, projectID, applicationID string) (Tenant, bool, error) {
	if !r.initialized() {
		return Tenant{}, false, ErrInvalid
	}
	tenant, ok := r.LookupTenant(accountID, applicationID)
	if !ok {
		return Tenant{}, false, nil
	}
	if r.data.Tenants[tenantKey(accountID, applicationID)].ProjectID != projectID {
		return Tenant{}, false, ErrConflict
	}
	return tenant, true, nil
}

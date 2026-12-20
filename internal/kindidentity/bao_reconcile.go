// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import "context"

// ReconcileBaoFoundation verifies the platform KV configuration and auth
// roles through the read-only Agent. A separate Kubernetes authentication
// role can create an exact installation role when the Agent observes it missing.
func ReconcileBaoFoundation(ctx context.Context) error {
	profile, err := configuredKindPKIProfile()
	if err != nil {
		return err
	}
	auditor := newAuditAgentClient(baoAuditSocket)
	defer auditor.CloseIdleConnections()
	if profile == databaseKindPKIProfile {
		read, cancel := context.WithTimeout(ctx, baoAuditTimeout)
		defer cancel()
		if err := verifyDatabaseBindingAudit(func(path string) (map[string]any, error) {
			return readBaoAudit(read, auditor, path)
		}); err != nil {
			return err
		}
	}
	return auditBaoFoundation(ctx, auditor, newPlatformFoundationRoleWriter(profile), profile)
}

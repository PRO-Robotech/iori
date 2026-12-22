// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import "context"

// ReconcileBaoFoundation verifies the platform KV configuration and auth
// roles with a read-only batch token. A separate Kubernetes authentication
// role can create an exact installation role after confirmed absence.
func ReconcileBaoFoundation(ctx context.Context) error {
	profile, err := configuredKindPKIProfile()
	if err != nil {
		return err
	}
	metrics, err := configuredMetricsRegistry()
	if err != nil {
		return err
	}
	auditor, closeAudit, err := openPlatformAudit(ctx)
	if err != nil {
		return err
	}
	defer closeAudit()
	if profile == databaseKindPKIProfile {
		read, cancel := context.WithTimeout(ctx, baoAuditTimeout)
		defer cancel()
		if err := verifyDatabaseBindingAudit(func(path string) (map[string]any, error) {
			return readBaoAudit(read, auditor, path)
		}); err != nil {
			return err
		}
	}
	if err := auditBaoFoundation(ctx, auditor, newPlatformFoundationRoleWriter(profile), profile); err != nil {
		return err
	}
	read, cancel := context.WithTimeout(ctx, baoAuditTimeout)
	defer cancel()
	return metrics.audit(read, auditor)
}

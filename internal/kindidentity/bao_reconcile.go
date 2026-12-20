// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

const baoRoleWriterSocket = "/var/run/iori/bao-role-writer/writer.sock"

// ReconcileBaoFoundation verifies the platform KV configuration and auth
// roles through the read-only Agent. A separate Agent can create the six
// application roles from the installation catalog when a role is missing.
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
	writer := newAuditAgentClient(baoRoleWriterSocket)
	defer writer.CloseIdleConnections()
	return auditBaoFoundation(ctx, auditor, writer, profile)
}

func createBaoFoundationRole(ctx context.Context, writer *http.Client, role FoundationRole) error {
	return createBaoFoundationRoleWithParameters(ctx, writer, role.Path(), foundationRoleCreateParameters(role))
}

func createBaoFoundationRoleWithParameters(ctx context.Context, writer *http.Client, path string, parameters map[string]string) error {
	body, err := json.Marshal(parameters)
	if err != nil {
		return fmt.Errorf("OpenBao foundation %s: unable to encode role", path)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://localhost/v1/"+path, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("OpenBao foundation %s: invalid create request", path)
	}
	request.Header.Set("X-Vault-Request", "true")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Cache-Control", "no-store")
	response, err := writer.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("OpenBao foundation %s: writer Agent request failed", path)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent && response.StatusCode != http.StatusOK {
		return fmt.Errorf("OpenBao foundation %s: role creation HTTP %d", path, response.StatusCode)
	}
	return nil
}

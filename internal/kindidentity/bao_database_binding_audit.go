// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
)

const (
	databaseBindingAuditDevice   = "mvp"
	databaseBindingAuditMount    = dbordereffect.OpenBaoAuditJournalMount
	databaseBindingAuditDir      = dbordereffect.OpenBaoAuditJournalDir
	databaseBindingAuditName     = dbordereffect.OpenBaoAuditJournalName
	databaseBindingAuditFile     = dbordereffect.OpenBaoAuditJournalPath
	databaseBindingAuditHashPath = "sys/audit-hash/" + databaseBindingAuditDevice

	DatabaseBindingAuditRole     = "iori-database-audit"
	DatabaseBindingAuditAudience = "iori://kind/" + DatabaseBindingAuditRole
)

func databaseBindingAuditHashIdentity() FoundationRole {
	identity := databaseOfferReaderIdentity()
	identity.Name = DatabaseBindingAuditRole
	return identity
}

func databaseBindingAuditHashParameters() map[string]string {
	parameters := databaseEnrollmentObserverParameters(DatabaseBindingAuditRole)
	parameters["audience"] = DatabaseBindingAuditAudience
	return parameters
}

func databaseBindingAuditHashPolicy() (string, error) {
	permission := databaseEnrollmentACL{
		Capabilities: []string{"update"},
		Required:     []string{"input"},
		Allowed:      map[string][]any{"input": {}},
	}
	policy, err := json.Marshal(map[string]any{"path": map[string]databaseEnrollmentACL{databaseBindingAuditHashPath: permission}})
	return string(policy), err
}

// The foundation supplies the literal ACL. Only the platform role writer
// can create its exact Kubernetes login role after the native policy check.
func reconcileDatabaseBindingAuditHashRole(ctx context.Context, auditor platformKubernetesSession, writer foundationRoleCreator) error {
	return reconcileDatabaseAuditRole(ctx, auditor, writer, databaseBindingAuditHashIdentity(), databaseBindingAuditHashParameters(),
		checkDatabaseBindingAuditHashRole)
}

func reconcileDatabaseCurrentAuditRole(ctx context.Context, auditor platformKubernetesSession, writer foundationRoleCreator) error {
	profile, _ := databaseCurrentBindingProfileFor(DatabaseCurrentBindingAudit)
	return reconcileDatabaseAuditRole(ctx, auditor, writer, profile.identity, profile.parameters(profile.identity.Name), func(data map[string]any) error {
		role := DatabaseEnrollmentKubernetesRole{Name: profile.identity.Name, Audience: profile.audience}
		if !matchesDatabaseProbeServiceRole(data, role, profile.audience, profile.uses, profile.identity, databaseOfferReaderTTL) {
			return errors.New("OpenBao database current audit role differs from its installed Kubernetes binding")
		}
		return nil
	})
}

func reconcileDatabaseAuditRole(ctx context.Context, auditor platformKubernetesSession, writer foundationRoleCreator, role FoundationRole,
	parameters map[string]string, checkRole func(map[string]any) error,
) error {
	read := func(path string) (map[string]any, error) { return readBaoAudit(ctx, auditor, path) }
	if err := checkDatabaseAuditHashPolicy(read, role.Name); err != nil {
		return err
	}
	data, err := read(role.Path())
	if writer != nil && errors.Is(err, errBaoAuditNotFound) && ctx.Err() == nil {
		writeErr := writer(ctx, role.Path(), parameters)
		data, err = read(role.Path())
		if err != nil {
			return errors.Join(writeErr, err)
		}
	}
	if err != nil {
		return err
	}
	return checkRole(data)
}

func checkDatabaseAuditHashPolicy(read func(string) (map[string]any, error), name string) error {
	policy, err := databaseBindingAuditHashPolicy()
	if err != nil {
		return err
	}
	actual, err := read("sys/policies/acl/" + name)
	if err != nil || actual["policy"] != policy || actual["expiration"] != nil ||
		actual["allow_wildcards_in_identity_templates"] != false || actual["allow_slashes_in_identity_templates"] != false {
		return errors.Join(errors.New("OpenBao database audit hash policy differs from its installed ACL"), err)
	}
	return nil
}

func checkDatabaseBindingAuditHashRole(data map[string]any) error {
	expected := baoAuditRole{role: databaseBindingAuditHashIdentity(), audience: DatabaseBindingAuditAudience, ttl: databaseOfferReaderTTLSeconds}
	if fields := expected.differentFields(data); len(fields) != 0 {
		return fmt.Errorf("OpenBao database audit hash role has unexpected fields %v", fields)
	}
	return nil
}

// Bootstrap configures this header with the initial root token. Reconciliation
// reads the two entries and withholds readiness if either one drifts.
func (b baoClient) configureDatabaseBindingAudit(ctx context.Context, token string) error {
	if err := b.call(ctx, http.MethodPost, dbordereffect.OpenBaoEffectAuditHeaderPath(), token, []byte(`{"hmac":true}`), nil); err != nil {
		return err
	}
	return verifyDatabaseBindingAudit(func(path string) (map[string]any, error) {
		var result struct {
			Data map[string]any `json:"data"`
		}
		if err := b.call(ctx, http.MethodGet, path, token, nil, &result); err != nil {
			return nil, err
		}
		return result.Data, nil
	})
}

func verifyDatabaseBindingAudit(read func(string) (map[string]any, error)) error {
	return verifyPinnedDatabaseBindingAudit(read, databaseBindingAuditFile)
}

func verifyPinnedDatabaseBindingAudit(read func(string) (map[string]any, error), file string) error {
	devices, err := read(dbordereffect.OpenBaoAuditDevicesPath)
	if err != nil {
		return err
	}
	if !dbordereffect.OpenBaoBindingAuditFileConfigured(devices, databaseBindingAuditDevice, file) {
		return errors.New("OpenBao database binding audit file device is not enrolled")
	}
	header, err := read(dbordereffect.OpenBaoEffectAuditHeaderPath())
	if err != nil {
		return err
	}
	if !dbordereffect.OpenBaoEffectAuditHeaderConfigured(header) {
		return errors.New("OpenBao database binding audit correlation header must use HMAC")
	}
	return nil
}

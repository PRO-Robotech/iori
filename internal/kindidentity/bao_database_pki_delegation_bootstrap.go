// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

func (b baoClient) readDatabaseDataPKIKubernetesAccessor(ctx context.Context, token string) (string, error) {
	mount, err := b.readDatabaseEnrollmentRecord(ctx, token, databaseDataPKIAuthMountRead)
	accessor := databaseEnrollmentMountAccessor(mount, "kubernetes", "auth_kubernetes_")
	if err != nil || !validDatabaseDataPKIKubernetesAccessor(accessor) {
		return "", errors.Join(errDatabaseDataPKI, err)
	}
	return accessor, nil
}

// readDatabaseDataPKIAuthority obtains both native identifiers from OpenBao
// and verifies the issuer against the sealed public trust projections.
func (b baoClient) readDatabaseDataPKIAuthority(ctx context.Context, token string, anchors map[string]string) (databaseDataPKIRootAuthorization, error) {
	var none databaseDataPKIRootAuthorization
	if ctx == nil || ctx.Err() != nil || token == "" {
		return none, errDatabaseDataPKI
	}
	root, intermediate := databaseDataCertificateAuthorities(anchors)
	if root == nil || intermediate == nil {
		return none, errDatabaseDataPKI
	}
	var issuer kindPKIResponse[kindPKIIssuerData]
	if err := b.call(ctx, http.MethodGet, databaseDataPKIIssuerPath, token, nil, &issuer); err != nil {
		return none, err
	}
	defer clear(issuer.Data.PrivateKey)
	if len(issuer.Data.PrivateKey) != 0 {
		return none, errDatabaseDataPKI
	}
	issuerID := issuer.Data.IssuerID
	if err := b.verifyDatabaseDataPKIIssuer(ctx, token, issuerID, root, intermediate); err != nil {
		return none, err
	}
	accessor, err := b.readDatabaseDataPKIKubernetesAccessor(ctx, token)
	if err != nil {
		return none, err
	}
	return planDatabaseDataPKIRootAuthorization(issuerID, accessor)
}

// prepareDatabaseDataPKIDelegation installs the fixed root-namespace ACLs
// during the initial Shamir setup. The bootstrap token belongs to the caller.
func (b baoClient) prepareDatabaseDataPKIDelegation(ctx context.Context, token string, anchors map[string]string) error {
	plan, err := b.readDatabaseDataPKIAuthority(ctx, token, anchors)
	if err != nil {
		return err
	}
	client := databaseEnrollmentClient{baoClient: b}
	policies := []DatabaseEnrollmentKubernetesRole{plan.Controller.Reader, plan.Controller.Writer,
		{PolicyPath: plan.SignerPolicyPath, PolicyBody: plan.SignerPolicyBody},
	}
	for _, policy := range policies {
		_, err := client.ensureDatabaseEnrollmentRecord(ctx, token, token, policy.PolicyPath, policy.PolicyPath, policy.PolicyBody,
			func(data map[string]any) bool {
				return matchesDatabaseDataPKIRootPolicy(data, policy.PolicyPath, policy.PolicyBody)
			})
		if err != nil {
			return err
		}
	}
	for _, role := range []DatabaseEnrollmentKubernetesRole{plan.Controller.Reader, plan.Controller.Writer} {
		identity := FoundationAuditor()
		identity.Name = role.Name
		_, err := client.ensureDatabaseEnrollmentRecord(ctx, token, token, role.RolePath, role.RolePath, role.RoleBody,
			func(data map[string]any) bool {
				return matchesDatabaseDataPKIKubernetesRole(data, role, identity, DatabaseEnrollmentAuthorizationTTLSeconds)
			})
		if err != nil {
			return err
		}
	}
	return b.verifyDatabaseDataPKIRootAuthorization(ctx, token, plan)
}

func (b baoClient) verifyDatabaseDataPKIRootAuthorization(ctx context.Context, token string, plan databaseDataPKIRootAuthorization) error {
	accessor, err := b.readDatabaseDataPKIKubernetesAccessor(ctx, token)
	if err != nil || accessor != plan.KubernetesAccessor {
		return errors.Join(errDatabaseDataPKI, err)
	}
	policy, err := b.readDatabaseEnrollmentRecord(ctx, token, plan.SignerPolicyPath)
	if err != nil || !matchesDatabaseDataPKIRootPolicy(policy, plan.SignerPolicyPath, plan.SignerPolicyBody) {
		return errors.Join(errDatabaseDataPKI, err)
	}
	for _, role := range []DatabaseEnrollmentKubernetesRole{plan.Controller.Reader, plan.Controller.Writer} {
		identity := FoundationAuditor()
		identity.Name = role.Name
		if err := b.verifyDatabaseDataPKIAuthorization(ctx, token, role, identity, DatabaseEnrollmentAuthorizationTTLSeconds); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func matchesDatabaseDataPKIRootPolicy(data map[string]any, path string, body json.RawMessage) bool {
	var expected struct {
		Policy string `json:"policy"`
	}
	name, ok := strings.CutPrefix(path, databaseDataPKIPolicyPath)
	return ok && name != "" && json.Unmarshal(body, &expected) == nil && expected.Policy != "" &&
		databaseDataPolicyVersion(data, name, expected.Policy) >= 0
}

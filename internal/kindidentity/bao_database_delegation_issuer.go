// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"regexp"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
)

const (
	DatabaseEnrollmentPolicyIssuerRole = "iori-database-policy-issuer"
	DatabaseEnrollmentRoleIssuerRole   = "iori-database-role-issuer"
)

var databaseEnrollmentManagedRoleName = regexp.MustCompile("^" + databaseEnrollmentRoleNamePrefix + "[0-9a-f]{32}-[rw]$")

type databaseEnrollmentIssuers struct {
	policy, binding DatabaseEnrollmentKubernetesRole
}

// The policy session creates CAS-protected ACL records. The binding session
// creates Kubernetes roles in two disjoint role prefixes with their fixed
// account bindings. The two controller sessions have separate audiences.
func planDatabaseEnrollmentIssuers() (databaseEnrollmentIssuers, error) {
	const rolePath = "auth/" + FoundationAuthMount + "/role"
	const policyPath = "sys/policies/acl/"
	managedPolicy := policyPath + databaseEnrollmentRoleNamePrefix + "*"
	managedRole := rolePath + "/" + databaseEnrollmentRoleNamePrefix + "*"
	reads := func() map[string]databaseEnrollmentACL {
		return map[string]databaseEnrollmentACL{
			policyPath + DatabaseEnrollmentPolicyIssuerRole:     databaseEnrollmentRead(),
			policyPath + DatabaseEnrollmentRoleIssuerRole:       databaseEnrollmentRead(),
			rolePath + "/" + DatabaseEnrollmentPolicyIssuerRole: databaseEnrollmentRead(),
			rolePath + "/" + DatabaseEnrollmentRoleIssuerRole:   databaseEnrollmentRead(),
		}
	}
	policies := reads()
	policies[rolePath] = databaseEnrollmentACL{Capabilities: []string{"list"}}
	policies[rolePath+"/"+DatabaseOfferReaderRole] = databaseEnrollmentRead()
	policies[managedRole] = databaseEnrollmentRead()
	policies[managedPolicy] = databaseEnrollmentWrite(map[string][]any{"policy": {}, "cas": {"-1"}, "cas_required": {true}})

	bindings := reads()
	bindings[managedPolicy] = databaseEnrollmentRead()
	rolePattern := databaseEnrollmentRoleNamePrefix + "*"
	bindings[managedRole] = databaseEnrollmentCreateKubernetesRole(databaseEnrollmentKubernetesParameters(rolePattern, "iori://kind/"+rolePattern))

	observerPattern := databaseEnrollmentObserverPrefix + "*"
	policies[rolePath+"/"+observerPattern] = databaseEnrollmentRead()
	policies[policyPath+observerPattern] = databaseEnrollmentWrite(map[string][]any{"policy": {}, "cas": {"-1"}, "cas_required": {true}})
	bindings[policyPath+observerPattern] = databaseEnrollmentRead()
	bindings[rolePath+"/"+observerPattern] = databaseEnrollmentCreateKubernetesRole(databaseEnrollmentObserverParameters(observerPattern))

	for _, probe := range []struct {
		prefix, audience string
		uses             int
	}{
		{databaseDataProbeRolePrefix, DatabaseDataProbeAudience, 1},
		{databaseBindingReadRolePrefix, DatabaseBindingProbeAudience, 1},
		{databaseBindingIssueRolePrefix, DatabaseBindingProbeAudience, 0},
	} {
		pattern := probe.prefix + "*"
		policies[rolePath+"/"+pattern] = databaseEnrollmentRead()
		policies[policyPath+pattern] = databaseEnrollmentWrite(map[string][]any{"policy": {}, "cas": {"-1"}, "cas_required": {true}})
		bindings[policyPath+pattern] = databaseEnrollmentRead()
		bindings[rolePath+"/"+pattern] = databaseEnrollmentCreateKubernetesRole(databaseProxyProbeKubernetesParameters(pattern, probe.audience, probe.uses))
	}
	for _, probe := range []struct {
		prefix string
		uses   int
	}{
		{databaseInitialBindingIssuePrefix, 0},
		{databaseInitialBindingLookupPrefix, 1},
	} {
		pattern := probe.prefix + "*"
		policies[rolePath+"/"+pattern] = databaseEnrollmentRead()
		policies[policyPath+pattern] = databaseEnrollmentWrite(map[string][]any{"policy": {}, "cas": {"-1"}, "cas_required": {true}})
		bindings[policyPath+pattern] = databaseEnrollmentRead()
		bindings[rolePath+"/"+pattern] = databaseEnrollmentCreateKubernetesRole(databaseInitialBindingUseParameters(pattern, probe.uses))
	}
	for _, purpose := range [...]DatabaseCurrentBindingPurpose{DatabaseCurrentBindingValues, DatabaseCurrentBindingMetadata} {
		profile, _ := databaseCurrentBindingProfileFor(purpose)
		pattern := profile.prefix + "*"
		policies[rolePath+"/"+pattern] = databaseEnrollmentRead()
		policies[policyPath+pattern] = databaseEnrollmentWrite(map[string][]any{"policy": {}, "cas": {"-1"}, "cas_required": {true}})
		bindings[policyPath+pattern] = databaseEnrollmentRead()
		bindings[rolePath+"/"+pattern] = databaseEnrollmentCreateKubernetesRole(profile.parameters(pattern))
	}

	policy, err := newDatabaseEnrollmentKubernetesRole(DatabaseEnrollmentPolicyIssuerRole, policies)
	if err != nil {
		return databaseEnrollmentIssuers{}, err
	}
	binding, err := newDatabaseEnrollmentKubernetesRole(DatabaseEnrollmentRoleIssuerRole, bindings)
	return databaseEnrollmentIssuers{policy: policy, binding: binding}, err
}

func databaseEnrollmentCreateKubernetesRole(values map[string]string) databaseEnrollmentACL {
	parameters := make(map[string][]any, len(values))
	for name, value := range values {
		parameters[name] = []any{value}
	}
	createRole := databaseEnrollmentWrite(parameters)
	createRole.Capabilities = []string{"create"}
	createRole.Denied = map[string][]any{
		"audience":       {"*,*", "* *", "*\t*", "*\r*", "*\n*"},
		"token_policies": {"*,*", "* *", "*\t*", "*\r*", "*\n*", "*/*"},
	}
	return createRole
}

func (b baoClient) prepareDatabaseEnrollmentDelegationIssuer(ctx context.Context, token, kubernetesCA string) error {
	if _, err := openBaoCARoots([]byte(kubernetesCA), time.Now()); err != nil {
		return errors.New("invalid Kubernetes CA for OpenBao database enrollment auth")
	}
	return b.configureDatabaseEnrollmentDelegationIssuer(ctx, token, map[string]any{
		"kubernetes_host": FoundationKubernetesHost, "kubernetes_ca_cert": kubernetesCA, "disable_local_ca_jwt": false,
	})
}

func (b baoClient) configureDatabaseEnrollmentDelegationIssuer(ctx context.Context, token string, kubernetesConfig map[string]any) error {
	issuers, err := planDatabaseEnrollmentIssuers()
	if err != nil {
		return err
	}
	paths := []foundationWrite{
		{"sys/namespaces/" + dbordereffect.DatabaseEnrollmentParentNamespace, map[string]string{}},
		{dbordereffect.DatabaseEnrollmentParentNamespace + "/sys/auth/" + FoundationAuthMount, map[string]string{"type": "kubernetes"}},
		{databaseEnrollmentAuthPrefix + "/config", kubernetesConfig},
		{issuers.policy.PolicyPath, issuers.policy.PolicyBody},
		{issuers.binding.PolicyPath, issuers.binding.PolicyBody},
		{issuers.policy.RolePath, issuers.policy.RoleBody},
		{issuers.binding.RolePath, issuers.binding.RoleBody},
	}
	for _, write := range paths {
		payload, err := json.Marshal(write.data)
		if err != nil {
			return errors.New("could not encode OpenBao database enrollment bootstrap request")
		}
		if err := b.call(ctx, http.MethodPost, write.path, token, payload, nil); err != nil {
			return err
		}
	}
	if err := b.checkDatabaseEnrollmentIssuers(ctx, token, issuers); err != nil {
		return err
	}
	if err := b.configureDatabaseOfferReader(ctx, token, issuers); err != nil {
		return err
	}
	jobs, err := ConfiguredNativeJobs()
	if err != nil {
		return err
	}
	if jobs && os.Getenv(ioriCertificateProfileEnv) == ioriDatabaseCertificateProfile {
		if err := b.configureCNPGMigrationStage(ctx, token, kubernetesConfig); err != nil {
			return err
		}
		if os.Getenv(CNPGMigrationHolderEnabledEnv) == "true" {
			return b.configureCNPGMigrationHolder(ctx, token, kubernetesConfig)
		}
	}
	return nil
}

// IssueBaoDatabaseEnrollmentDelegation creates the exact authorization records
// used by ReconcileBaoDatabaseEnrollment. Its two short sessions use distinct
// Kubernetes audiences and stay inside the trusted platform controller.
func IssueBaoDatabaseEnrollmentDelegation(ctx context.Context, cfg DatabaseEnrollmentReconcileConfig, desired DatabaseEnrollmentDesired) error {
	bao, err := newDatabaseEnrollmentBao(ctx, cfg)
	if err != nil {
		return err
	}
	defer bao.http.CloseIdleConnections()
	return bao.issueDatabaseEnrollmentDelegation(ctx, cfg, desired)
}

func (b baoClient) issueDatabaseEnrollmentDelegation(ctx context.Context, cfg DatabaseEnrollmentReconcileConfig,
	desired DatabaseEnrollmentDesired,
) error {
	delegation, err := PlanDatabaseEnrollmentDelegation(desired, cfg.Anchors)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, databaseEnrollmentReconcileTimeout)
	defer cancel()
	before, err := confirmDatabaseEnrollment(ctx, cfg, desired)
	if err != nil {
		return err
	}
	ctx, stop := context.WithDeadline(ctx, before.ValidUntil)
	defer stop()
	checkCurrent := databaseEnrollmentCurrentCheck(cfg, desired, before)

	issuer := databaseEnrollmentIssuer(cfg.Anchors)
	if issuer == nil {
		return errors.New("invalid native D5 certificate issuer")
	}
	if err := b.confirmDatabaseEnrollmentIssuer(ctx, "", issuer); err != nil {
		return err
	}
	return b.issueDatabaseEnrollmentRoles(ctx, cfg.KubernetesJWT, before, delegation, checkCurrent)
}

func (b baoClient) issueDatabaseEnrollmentRoles(ctx context.Context, kubernetesJWT DatabaseEnrollmentKubernetesJWT,
	before DatabaseEnrollmentConfirmation, delegation DatabaseEnrollmentDelegation, checkCurrent func(context.Context) (time.Time, error),
) error {
	issuer, err := b.newDatabaseEnrollmentRoleIssuer(ctx, kubernetesJWT, before)
	if err != nil {
		return err
	}
	observer, err := planDatabaseEnrollmentObserver(before.Scope, before.EnrollmentGeneration)
	if err != nil {
		return err
	}
	return issuer.issue(ctx, []DatabaseEnrollmentKubernetesRole{delegation.Reader, delegation.Writer, observer}, checkCurrent)
}

type databaseEnrollmentRoleIssuer struct {
	baoClient
	issuers                   databaseEnrollmentIssuers
	policyToken, bindingToken string
	expiresAt                 time.Time
}

func (b baoClient) newDatabaseEnrollmentRoleIssuer(ctx context.Context, kubernetesJWT DatabaseEnrollmentKubernetesJWT,
	before DatabaseEnrollmentConfirmation,
) (databaseEnrollmentRoleIssuer, error) {
	var none databaseEnrollmentRoleIssuer
	issuers, err := planDatabaseEnrollmentIssuers()
	if err != nil {
		return none, err
	}
	policyToken, policyExpiry, err := b.loginDatabaseEnrollment(ctx, kubernetesJWT, before, issuers.policy)
	if err != nil {
		return none, err
	}
	bindingToken, bindingExpiry, err := b.loginDatabaseEnrollment(ctx, kubernetesJWT, before, issuers.binding)
	if err != nil {
		return none, err
	}
	return databaseEnrollmentRoleIssuer{baoClient: b, issuers: issuers, policyToken: policyToken, bindingToken: bindingToken,
		expiresAt: earlierDatabaseEnrollmentDeadline(policyExpiry, bindingExpiry)}, nil
}

func (b databaseEnrollmentRoleIssuer) issue(ctx context.Context, roles []DatabaseEnrollmentKubernetesRole,
	checkCurrent func(context.Context) (time.Time, error),
) error {
	policyToken, bindingToken := b.policyToken, b.bindingToken
	ctx, expire := context.WithDeadline(ctx, b.expiresAt)
	defer expire()
	verifyIssuers := func() error {
		for _, token := range []string{policyToken, bindingToken} {
			if err := b.checkDatabaseEnrollmentIssuers(ctx, token, b.issuers); err != nil {
				return err
			}
		}
		return nil
	}
	if err := verifyIssuers(); err != nil {
		return err
	}
	for _, role := range roles {
		if err := b.verifyDatabaseEnrollmentDelegationRecords(ctx, policyToken, bindingToken, role); err != nil {
			return err
		}
	}
	writer := databaseEnrollmentClient{baoClient: b.baoClient, checkWrite: checkCurrent}
	for _, role := range roles {
		read := func() (map[string]any, error) {
			policy, err := b.readDatabaseEnrollmentRecord(ctx, bindingToken, role.PolicyPath)
			if err != nil || policy != nil {
				return policy, err
			}
			return nil, b.checkNoDatabaseEnrollmentPolicyBinding(ctx, policyToken, role.Name)
		}
		_, err := writer.ensureDatabaseEnrollmentState(ctx, policyToken, role.PolicyPath, role.PolicyBody, read,
			func(data map[string]any) bool { return matchesDatabaseEnrollmentPolicy(data, role) })
		if err != nil {
			return err
		}
	}
	for _, role := range roles {
		if err := b.checkDatabaseEnrollmentPolicy(ctx, bindingToken, role); err != nil {
			return err
		}
		_, err := writer.ensureDatabaseEnrollmentRecord(ctx, policyToken, bindingToken, role.RolePath, role.RolePath, role.RoleBody,
			func(data map[string]any) bool { return matchesDatabaseManagedKubernetesRole(data, role) })
		if err != nil {
			return err
		}
	}
	if err := verifyIssuers(); err != nil {
		return err
	}
	for _, role := range roles {
		if err := b.checkDatabaseEnrollmentPolicy(ctx, bindingToken, role); err != nil {
			return err
		}
		data, err := b.readDatabaseEnrollmentRecord(ctx, policyToken, role.RolePath)
		if err != nil || !matchesDatabaseManagedKubernetesRole(data, role) {
			return errors.Join(errors.New("OpenBao database Kubernetes role differs from the exact scope plan"), err)
		}
	}

	until, err := checkCurrent(ctx)
	if err != nil {
		return err
	}
	return checkDatabaseEnrollmentDeadline(ctx, until)
}

func (b baoClient) checkDatabaseEnrollmentIssuers(ctx context.Context, token string, issuers databaseEnrollmentIssuers) error {
	if err := b.checkDatabaseEnrollmentAuthority(ctx, token, issuers.policy); err != nil {
		return err
	}
	return b.checkDatabaseEnrollmentAuthority(ctx, token, issuers.binding)
}

func (b baoClient) verifyDatabaseEnrollmentDelegationRecords(ctx context.Context, policyToken, bindingToken string,
	role DatabaseEnrollmentKubernetesRole,
) error {
	policy, err := b.readDatabaseEnrollmentRecord(ctx, bindingToken, role.PolicyPath)
	if err != nil || (policy != nil && !matchesDatabaseEnrollmentPolicy(policy, role)) {
		return errors.Join(errors.New("OpenBao database delegated policy does not match the planned record"), err)
	}
	record, err := b.readDatabaseEnrollmentRecord(ctx, policyToken, role.RolePath)
	if err != nil || (record != nil && (policy == nil || !matchesDatabaseManagedKubernetesRole(record, role))) {
		return errors.Join(errors.New("OpenBao database delegated role exists outside the planned policy binding"), err)
	}
	if policy == nil {
		return b.checkNoDatabaseEnrollmentPolicyBinding(ctx, policyToken, role.Name)
	}
	return nil
}

func matchesDatabaseManagedKubernetesRole(data map[string]any, role DatabaseEnrollmentKubernetesRole) bool {
	if profile, valid := databaseCurrentBindingProfileForRole(role.Name); valid {
		return matchesDatabaseProbeServiceRole(data, role, profile.audience, profile.uses, profile.identity, databaseOfferReaderTTL)
	}
	switch {
	case databaseEnrollmentObserverName.MatchString(role.Name):
		return matchesDatabaseEnrollmentObserver(data, role)
	case databaseDataProbeRoleName.MatchString(role.Name):
		return matchesDatabaseProxyProbeKubernetesRole(data, role, DatabaseDataProbeAudience, 1)
	case databaseBindingReadRoleName.MatchString(role.Name):
		return matchesDatabaseProxyProbeKubernetesRole(data, role, DatabaseBindingProbeAudience, 1)
	case databaseBindingIssueRoleName.MatchString(role.Name):
		return matchesDatabaseProxyProbeKubernetesRole(data, role, DatabaseBindingProbeAudience, 0)
	case databaseInitialBindingIssueName.MatchString(role.Name):
		return matchesDatabaseInitialBindingUseRole(data, role, 0)
	case databaseInitialBindingLookupName.MatchString(role.Name):
		return matchesDatabaseInitialBindingUseRole(data, role, 1)
	default:
		return matchesDatabaseEnrollmentKubernetesRole(data, role)
	}
}

// A policy name can already occur in a Kubernetes role even while its ACL
// record is missing. Creating that ACL would immediately activate the role.
// Inspect the dedicated catalog before creation, including alternate role names.
func (b baoClient) checkNoDatabaseEnrollmentPolicyBinding(ctx context.Context, token, policyName string) error {
	const rolePath = databaseEnrollmentAuthPrefix + "/role"
	catalog, err := b.observeDatabaseEnrollment(ctx, "LIST", token, rolePath, nil)
	if err != nil || catalog == nil {
		return errors.Join(errors.New("could not confirm the OpenBao database role catalog"), err)
	}
	keys, ok := catalog["keys"].([]any)
	if !ok {
		return errors.New("invalid OpenBao database role catalog")
	}
	for _, key := range keys {
		name, _ := key.(string)
		_, currentBinding := databaseCurrentBindingProfileForRole(name)
		if name != DatabaseEnrollmentPolicyIssuerRole && name != DatabaseEnrollmentRoleIssuerRole && name != DatabaseOfferReaderRole &&
			!databaseEnrollmentManagedRoleName.MatchString(name) && !databaseEnrollmentObserverName.MatchString(name) &&
			!databaseDataProbeRoleName.MatchString(name) && !databaseBindingReadRoleName.MatchString(name) && !databaseBindingIssueRoleName.MatchString(name) &&
			!databaseInitialBindingIssueName.MatchString(name) && !databaseInitialBindingLookupName.MatchString(name) && !currentBinding {
			return errors.New("unexpected role in the OpenBao database authorization catalog")
		}
		role, err := b.readDatabaseEnrollmentRecord(ctx, token, rolePath+"/"+name)
		policies, ok := role["token_policies"].([]any)
		if err != nil || !ok {
			return errors.Join(errors.New("could not read an OpenBao database role policy binding"), err)
		}
		if name == DatabaseOfferReaderRole && !matchesDatabaseOfferReaderRole(role) {
			return errors.New("OpenBao database offer reader role differs from the exact plan")
		}
		if slices.Contains(policies, any(policyName)) {
			return errors.New("OpenBao database policy already has a role binding")
		}
	}
	return nil
}

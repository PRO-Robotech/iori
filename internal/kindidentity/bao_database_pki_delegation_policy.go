// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	DatabaseDataPKIReaderRole = "iori-database-pki-reader"
	DatabaseDataPKIWriterRole = "iori-database-pki-writer"

	databaseDataPKISignerPolicyName = "iori-database-pki-signer"
	databaseDataPKISignerNamespace  = "prt-iori"
	databaseDataPKISignerSAPrefix   = "db-data-"
	databaseDataPKISignerRolePrefix = "bao-" + databaseDataPKISignerSAPrefix
	databaseDataPKIRolePathPrefix   = databaseDataPKIMount + "/roles/" + databaseDataPKISignerSAPrefix
	databaseDataPKIAuthMountRead    = "sys/mounts/auth/" + FoundationAuthMount
)

type databaseDataPKIRootAuthorization struct {
	IssuerID           string
	Controller         DatabaseEnrollmentDelegation
	KubernetesAccessor string
	PKIRoleParameters  map[string]string
	SignerPolicyName   string
	SignerPolicyPath   string
	SignerPolicyBody   json.RawMessage
}

func planDatabaseDataPKIRootAuthorization(issuerID, kubernetesAccessor string) (databaseDataPKIRootAuthorization, error) {
	var none databaseDataPKIRootAuthorization
	if !entityID.MatchString(issuerID) || issuerID == "00000000-0000-0000-0000-000000000000" ||
		!validDatabaseDataPKIKubernetesAccessor(kubernetesAccessor) {
		return none, errDatabaseDataPKI
	}

	identity := routeIssuerAlias(kubernetesAccessor, "service_account_name")
	parameters := databaseDataPKIRoleParameters(identity, issuerID)
	parameters["allowed_domains_template"] = "true"
	authorization := databaseDataPKIRootAuthorization{IssuerID: issuerID, KubernetesAccessor: kubernetesAccessor, PKIRoleParameters: parameters,
		SignerPolicyName: databaseDataPKISignerPolicyName, SignerPolicyPath: databaseDataPKIPolicyPath + databaseDataPKISignerPolicyName}

	var err error
	authorization.SignerPolicyBody, err = databaseDataPKIRootSignerPolicy(identity)
	if err != nil {
		return none, err
	}

	reader, writer := FoundationAuditor(), FoundationAuditor()
	reader.Name, writer.Name = DatabaseDataPKIReaderRole, DatabaseDataPKIWriterRole
	rolePattern := FoundationKubernetesRolePrefix + databaseDataPKISignerRolePrefix + "*"
	read := databaseEnrollmentRead()
	readerPaths := map[string]databaseEnrollmentACL{
		databaseDataPKIIssuerPath: read, databaseDataPKIAuthMountRead: databaseEnrollmentRead("sudo"),
		databaseDataPKIRolePathPrefix + "*": read, rolePattern: read, authorization.SignerPolicyPath: read,
		reader.Path(): read, writer.Path(): read,
		databaseDataPKIPolicyPath + reader.Name: read, databaseDataPKIPolicyPath + writer.Name: read,
	}
	authorization.Controller.Reader, err = databaseDataPKIControllerAuthorization(reader, readerPaths)
	if err != nil {
		return none, err
	}

	pkiParameters := make(map[string][]any, len(parameters))
	for field, value := range parameters {
		pkiParameters[field] = []any{value}
	}
	signer := FoundationRole{Name: databaseDataPKISignerRolePrefix + "*", Namespace: databaseDataPKISignerNamespace, ServiceAccount: databaseDataPKISignerSAPrefix + "*"}
	signerParameters := databaseDataPKISignerParameters(signer, "vault://"+signer.Namespace+"/"+signer.Name)
	bind := databaseEnrollmentCreateKubernetesRole(signerParameters)
	bind.Denied["bound_service_account_names"] = []any{"*,*", "***", "*?*", "*[*", "*]*", "*{*", "*}*", "*\\*", "*/*", "* *", "*\t*", "*\r*", "*\n*"}
	bind.Denied["audience"] = append(bind.Denied["audience"], "***", "*?*", "*[*", "*]*", "*{*", "*}*", "*\\*")
	writerPaths := map[string]databaseEnrollmentACL{
		databaseDataPKIRolePathPrefix + "*": databaseEnrollmentWrite(pkiParameters),
		rolePattern:                         bind,
	}
	authorization.Controller.Writer, err = databaseDataPKIControllerAuthorization(writer, writerPaths)
	if err != nil {
		return none, err
	}
	return authorization, nil
}

func validDatabaseDataPKIKubernetesAccessor(accessor string) bool {
	const prefix = "auth_kubernetes_"
	suffix, ok := strings.CutPrefix(accessor, prefix)
	return ok && suffix != "" && jwsv1.ValidID(accessor) && !strings.ContainsAny(suffix, ".~")
}

func databaseDataPKIRootSignerPolicy(identity string) (json.RawMessage, error) {
	access := databaseEnrollmentWrite(map[string][]any{
		"csr": {}, "ttl": {databaseDataCertificateDuration}, "common_name": {databaseDataPKISignerSAPrefix + "*"},
		"exclude_cn_from_sans": {"true"}, "alt_names": {""}, "ip_sans": {""}, "uri_sans": {""},
	})
	access.Capabilities = []string{"update"}
	access.Denied = map[string][]any{
		"common_name":          {"*@*", "*,*", "* *", "*\t*", "*\n*", "*\r*", "*/*", "***", "*?*", "*\\*"},
		"exclude_cn_from_sans": {false, "false"},
	}
	document, err := json.Marshal(map[string]any{"path": map[string]databaseEnrollmentACL{
		databaseDataPKIMount + "/sign/" + identity: access,
		"sys/health": databaseEnrollmentRead(),
	}})
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{"policy": string(document), "cas": "-1", "cas_required": true})
}

func databaseDataPKISignerParameters(identity FoundationRole, audience string) map[string]string {
	parameters := databaseEnrollmentKubernetesParameters(databaseDataPKISignerPolicyName, audience)
	parameters["bound_service_account_names"] = identity.ServiceAccount
	parameters["bound_service_account_namespaces"] = identity.Namespace
	parameters["token_ttl"] = strconv.Itoa(databaseDataPKISignerTTL) + "s"
	parameters["token_max_ttl"] = parameters["token_ttl"]
	return parameters
}

func databaseDataPKISignerAuthorization(identity FoundationRole, audience string, root databaseDataPKIRootAuthorization) (DatabaseEnrollmentKubernetesRole, error) {
	if identity.Namespace != databaseDataPKISignerNamespace || !databaseDataNativeRole.MatchString(identity.ServiceAccount) ||
		identity.Name != "bao-"+identity.ServiceAccount || audience != "vault://"+identity.Namespace+"/"+identity.Name ||
		root.SignerPolicyName != databaseDataPKISignerPolicyName || root.SignerPolicyPath != databaseDataPKIPolicyPath+databaseDataPKISignerPolicyName {
		return DatabaseEnrollmentKubernetesRole{}, errDatabaseDataPKI
	}
	body, err := json.Marshal(databaseDataPKISignerParameters(identity, audience))
	if err != nil {
		return DatabaseEnrollmentKubernetesRole{}, err
	}
	return DatabaseEnrollmentKubernetesRole{Name: identity.Name, Audience: audience, RolePath: identity.Path(), RoleBody: body,
		PolicyPath: root.SignerPolicyPath, PolicyBody: root.SignerPolicyBody}, nil
}

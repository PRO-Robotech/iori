// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

const (
	databaseDataPKIMount      = "pki-" + kindD5BindingClientCA
	databaseDataPKIIssuerPath = databaseDataPKIMount + "/issuer/default"
	databaseDataPKIPolicyPath = "sys/policies/acl/"
	databaseDataPKISignerTTL  = 60
)

var errDatabaseDataPKI = errors.New("OpenBao database certificate PKI is unconfirmed")

// BaoDatabaseDataPKIPlan is the public per-publication installation plan.
// Controller describes the preauthorized OpenBao read and write sessions.
// Signer describes the separate identity used by cert-manager through the Issuer.
type BaoDatabaseDataPKIPlan struct {
	Issuer            BaoDatabaseDataPKIIssuer
	PKIRolePath       string
	PKIRoleParameters map[string]string
	Signer            DatabaseEnrollmentKubernetesRole
	Controller        DatabaseEnrollmentDelegation
}

// BaoDatabaseDataPKIIssuer is the namespaced cert-manager Issuer object. Its
// serviceAccountRef names the dedicated prt-iori ServiceAccount. Its vault
// authentication uses cert-manager's default Vault audience for that Issuer.
type BaoDatabaseDataPKIIssuer struct {
	APIVersion string                             `json:"apiVersion"`
	Kind       string                             `json:"kind"`
	Metadata   BaoDatabaseDataCertificateMetadata `json:"metadata"`
	Spec       struct {
		Vault struct {
			Server   string `json:"server"`
			Path     string `json:"path"`
			CABundle []byte `json:"caBundle"`
			Auth     struct {
				Kubernetes struct {
					MountPath         string `json:"mountPath"`
					Role              string `json:"role"`
					ServiceAccountRef struct {
						Name string `json:"name"`
					} `json:"serviceAccountRef"`
				} `json:"kubernetes"`
			} `json:"auth"`
		} `json:"vault"`
	} `json:"spec"`
}

// PlanBaoDatabaseDataPKI builds the Issuer and native records for the exact
// WAL-confirmed publication. issuerID is the OpenBao UUID of the installed D5
// intermediate, and tlsCA is the independently confirmed OpenBao listener CA.
func PlanBaoDatabaseDataPKI(publication dborderowner.Publication, issuerID string, tlsCA []byte, kubernetesAccessor string) (BaoDatabaseDataPKIPlan, error) {
	var plan BaoDatabaseDataPKIPlan
	certificate, err := BuildBaoDatabaseDataCertificate(publication)
	if err != nil || !entityID.MatchString(issuerID) || issuerID == "00000000-0000-0000-0000-000000000000" {
		return plan, errDatabaseDataPKI
	}
	if _, err := openBaoCARoots(tlsCA, time.Now()); err != nil {
		return plan, errDatabaseDataPKI
	}
	root, err := planDatabaseDataPKIRootAuthorization(issuerID, kubernetesAccessor)
	if err != nil {
		return plan, err
	}
	role, issuerName := certificate.Spec.CommonName, certificate.Spec.IssuerRef.Name
	identity := FoundationRole{Name: issuerName, Namespace: certificate.Metadata.Namespace, ServiceAccount: role}
	signPath := databaseDataPKIMount + "/sign/" + role
	plan.PKIRolePath = databaseDataPKIMount + "/roles/" + role
	plan.PKIRoleParameters = maps.Clone(root.PKIRoleParameters)
	plan.Issuer.APIVersion, plan.Issuer.Kind = databaseDataCertificateVersion, "Issuer"
	plan.Issuer.Metadata = BaoDatabaseDataCertificateMetadata{
		Name: identity.Name, Namespace: identity.Namespace, Annotations: certificate.Metadata.Annotations,
	}
	vault := &plan.Issuer.Spec.Vault
	vault.Server, vault.Path, vault.CABundle = publication.Vault.Origin, signPath, bytes.Clone(tlsCA)
	kube := &vault.Auth.Kubernetes
	kube.MountPath, kube.Role, kube.ServiceAccountRef.Name = "/v1/auth/"+FoundationAuthMount, identity.Name, identity.ServiceAccount
	signerAudience := "vault://" + identity.Namespace + "/" + identity.Name
	plan.Signer, err = databaseDataPKISignerAuthorization(identity, signerAudience, root)
	if err != nil {
		return BaoDatabaseDataPKIPlan{}, err
	}
	plan.Controller = root.Controller
	return plan, nil
}

// ValidateBaoDatabaseDataPKIIssuer verifies that the admitted Issuer still
// describes the same publication, public TLS trust, and Kubernetes login.
func ValidateBaoDatabaseDataPKIIssuer(plan BaoDatabaseDataPKIPlan, raw []byte) error {
	if len(raw) > maxJSON {
		return errDatabaseDataPKI
	}
	var found BaoDatabaseDataPKIIssuer
	got, err := nativecreate.DecodeObject(raw)
	if err != nil || json.Unmarshal(raw, &found) != nil {
		return errDatabaseDataPKI
	}
	want := plan.Issuer
	m := found.Metadata
	if found.APIVersion != want.APIVersion || found.Kind != want.Kind ||
		m.Name != want.Metadata.Name || m.Namespace != want.Metadata.Namespace ||
		!jwsv1.ValidJTI(m.UID) || m.ResourceVersion == "" || m.Generation < 1 ||
		m.DeletionTimestamp != nil || len(m.OwnerReferences) != 0 || !maps.Equal(m.Annotations, want.Metadata.Annotations) {
		return errDatabaseDataPKI
	}
	spec, err := json.Marshal(want.Spec)
	if err != nil {
		return errDatabaseDataPKI
	}
	expected, err := nativecreate.DecodeObject(spec)
	if err != nil || !reflect.DeepEqual(got["spec"], expected) {
		return errDatabaseDataPKI
	}
	return nil
}

func databaseDataPKIRoleParameters(role, issuerID string) map[string]string {
	return map[string]string{
		"issuer_ref": issuerID, "ttl": databaseDataCertificateDuration, "max_ttl": databaseDataCertificateDuration,
		"key_type": "ec", "key_bits": "256", "key_usage": "DigitalSignature",
		"require_cn": "true", "use_csr_common_name": "false", "use_csr_sans": "false",
		"allow_bare_domains": "true", "allowed_domains": role, "allowed_domains_template": "false",
		"allow_any_name": "false", "allow_localhost": "false", "allow_token_displayname": "false",
		"allow_subdomains": "false", "allow_glob_domains": "false", "allow_globs_in_identity_templates": "false",
		"allow_wildcard_certificates": "false", "enforce_hostnames": "true", "allow_ip_sans": "false",
		"allowed_uri_sans": "", "allowed_uri_sans_template": "false", "allowed_other_sans": "", "allowed_user_ids": "",
		"server_flag": "false", "client_flag": "true", "code_signing_flag": "false", "email_protection_flag": "false",
		"basic_constraints_valid_for_non_ca": "true", "generate_lease": "false", "no_store": "false",
		"not_before_bound": "forbid", "not_after_bound": "forbid", "ext_key_usage": "", "ext_key_usage_oids": "",
	}
}

func databaseDataPKIControllerAuthorization(identity FoundationRole, paths map[string]databaseEnrollmentACL) (DatabaseEnrollmentKubernetesRole, error) {
	document, err := json.Marshal(map[string]any{"path": paths})
	if err != nil {
		return DatabaseEnrollmentKubernetesRole{}, errDatabaseDataPKI
	}
	return databaseDataPKIAuthorization(identity, identity.Audience(), DatabaseEnrollmentAuthorizationTTLSeconds, string(document))
}

func databaseDataPKIAuthorization(identity FoundationRole, audience string, ttl int, policy string) (DatabaseEnrollmentKubernetesRole, error) {
	parameters := databaseEnrollmentKubernetesParameters(identity.Name, audience)
	parameters["bound_service_account_names"] = identity.ServiceAccount
	parameters["bound_service_account_namespaces"] = identity.Namespace
	parameters["token_ttl"] = strconv.Itoa(ttl) + "s"
	parameters["token_max_ttl"] = parameters["token_ttl"]
	role, err := json.Marshal(parameters)
	if err != nil {
		return DatabaseEnrollmentKubernetesRole{}, errDatabaseDataPKI
	}
	acl, err := json.Marshal(map[string]any{"policy": policy, "cas": "-1", "cas_required": true})
	if err != nil {
		return DatabaseEnrollmentKubernetesRole{}, errDatabaseDataPKI
	}
	return DatabaseEnrollmentKubernetesRole{Name: identity.Name, Audience: audience, RolePath: identity.Path(), RoleBody: role,
		PolicyPath: databaseDataPKIPolicyPath + identity.Name, PolicyBody: acl,
	}, nil
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"
)

func TestBaoDatabaseDataPKIRootDelegationPolicy(t *testing.T) {
	const issuerID = "24a376a8-d7e0-4f0d-8eed-20b261f28799"
	const accessor = "auth_kubernetes_fd347fb9"
	const identity = "{{identity.entity.aliases." + accessor + ".metadata.service_account_name}}"
	root, err := planDatabaseDataPKIRootAuthorization(issuerID, accessor)
	if err != nil {
		t.Fatal(err)
	}
	reader, writer := root.Controller.Reader, root.Controller.Writer
	if reader.Name != DatabaseDataPKIReaderRole || writer.Name != DatabaseDataPKIWriterRole || reader.Audience == writer.Audience {
		t.Fatal("root controller records share an authorization audience")
	}
	policy := func(body json.RawMessage) map[string]databaseEnrollmentACL {
		t.Helper()
		var record struct {
			Policy      string `json:"policy"`
			CAS         string `json:"cas"`
			CASRequired bool   `json:"cas_required"`
		}
		var rules struct {
			Paths map[string]databaseEnrollmentACL `json:"path"`
		}
		if json.Unmarshal(body, &record) != nil || record.CAS != "-1" || !record.CASRequired ||
			json.Unmarshal([]byte(record.Policy), &rules) != nil || len(rules.Paths) == 0 {
			t.Fatal("root PKI policy is not an immutable ACL record")
		}
		return rules.Paths
	}

	reads := policy(reader.PolicyBody)
	for path, access := range reads {
		if !slices.Contains(access.Capabilities, "read") ||
			(!slices.Equal(access.Capabilities, []string{"read"}) && (path != databaseDataPKIAuthMountRead || !slices.Equal(access.Capabilities, []string{"read", "sudo"}))) {
			t.Fatalf("root PKI reader can mutate %s", path)
		}
	}
	writes := policy(writer.PolicyBody)
	pki, hasPKI := writes[databaseDataPKIRolePathPrefix+"*"]
	auth, hasAuth := writes[FoundationKubernetesRolePrefix+databaseDataPKISignerRolePrefix+"*"]
	if len(writes) != 2 || !hasPKI || !hasAuth || !slices.Equal(auth.Capabilities, []string{"create"}) ||
		!slices.Equal(pki.Capabilities, []string{"create", "update"}) || len(pki.Allowed) != len(root.PKIRoleParameters) ||
		len(pki.Required) != len(root.PKIRoleParameters) {
		t.Fatal("root PKI writer can act outside its role families")
	}
	for key, value := range root.PKIRoleParameters {
		if !slices.Contains(pki.Required, key) || !reflect.DeepEqual(pki.Allowed[key], []any{value}) {
			t.Fatalf("root PKI writer can vary fixed role attribute %s", key)
		}
	}
	if root.PKIRoleParameters["allowed_domains"] != identity || root.PKIRoleParameters["allowed_domains_template"] != "true" ||
		root.PKIRoleParameters["issuer_ref"] != issuerID || root.PKIRoleParameters["use_csr_common_name"] != "false" ||
		root.PKIRoleParameters["use_csr_sans"] != "false" || root.PKIRoleParameters["server_flag"] != "false" {
		t.Fatal("root PKI role is not pinned to its identity and client-certificate issuer")
	}
	if !reflect.DeepEqual(auth.Allowed["token_policies"], []any{root.SignerPolicyName}) ||
		!reflect.DeepEqual(auth.Allowed["bound_service_account_namespaces"], []any{"prt-iori"}) ||
		!reflect.DeepEqual(auth.Allowed["bound_service_account_names"], []any{"db-data-*"}) ||
		!slices.Contains(auth.Denied["bound_service_account_names"], any("***")) {
		t.Fatal("root PKI writer can bind a widened signer identity")
	}
	sign := policy(root.SignerPolicyBody)
	access, ok := sign[databaseDataPKIMount+"/sign/"+identity]
	if len(sign) != 2 || !slices.Equal(sign["sys/health"].Capabilities, []string{"read"}) || !ok ||
		!slices.Equal(access.Capabilities, []string{"update"}) || !slices.Contains(access.Required, "exclude_cn_from_sans") ||
		!slices.Contains(access.Required, "common_name") || !slices.Contains(access.Required, "ttl") ||
		!slices.Contains(access.Denied["common_name"], any("*@*")) || !slices.Contains(access.Denied["common_name"], any("*,*")) {
		t.Fatal("signer can use another D5 role family or an ambiguous certificate subject")
	}
	for _, field := range []string{"alt_names", "ip_sans", "uri_sans"} {
		if !reflect.DeepEqual(access.Allowed[field], []any{""}) {
			t.Fatalf("signer can send unapproved %s", field)
		}
	}
	for _, field := range []string{"other_sans", "user_ids"} {
		if _, ok := access.Allowed[field]; ok {
			t.Fatalf("signer can send unapproved %s", field)
		}
	}
}

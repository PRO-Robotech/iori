// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
)

func TestBaoDatabaseEnrollmentReadbackMatchesWriter(t *testing.T) {
	desired, anchors, native := newBaoDatabaseEnrollmentNativeFixture(t)
	names, err := dbordereffect.DatabaseEnrollmentNames(desired.Scope, desired.Generation)
	if err != nil {
		t.Fatal(err)
	}
	base := names.Namespace + "/"
	objects := map[string]map[string]any{
		databaseEnrollmentNamespacePath(names.Namespace): native.Namespace,
		base + "sys/mounts":                     {databasePrimaryMount + "/": native.PrimaryMount, databaseBindingMount + "/": native.BindingMount},
		base + "sys/auth":                       {databaseCertMount + "/": native.AuthMount},
		base + databasePrimaryMount + "/config": native.PrimaryConfig,
		base + databaseBindingMount + "/config": native.BindingConfig,
	}
	for _, role := range native.Roles {
		objects[base+"auth/"+databaseCertMount+"/certs/"+role.Name] = role.Certificate
		objects[base+"sys/policies/acl/"+role.Name] = role.Policy
		objects[base+"identity/entity/name/"+role.Name] = role.Entity
	}
	writer := databaseEnrollmentClient{baoClient: baoClient{origin: "https://bao.fixture",
		http: &http.Client{Transport: databaseDataCertificateTransport(func(request *http.Request) (*http.Response, error) {
			data := objects[strings.TrimPrefix(request.URL.Path, "/v1/")]
			if request.Method != http.MethodGet || data == nil {
				t.Fatalf("verified existing enrollment attempted %s %s", request.Method, request.URL.Path)
			}
			raw, err := json.Marshal(map[string]any{"data": data})
			if err != nil {
				t.Fatal(err)
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(raw))}, nil
		})}}}
	written, err := writer.provision(t.Context(), "fixture-reader", "fixture-writer", desired, names, databaseEnrollmentIssuer(anchors))
	if err != nil {
		t.Fatal(err)
	}
	observed, err := VerifyBaoDatabaseEnrollmentReadback(desired.Scope, desired.Generation, anchors, native)
	if err != nil || !reflect.DeepEqual(written, observed.Receipt) || observed.OpenBaoServerSPKISHA256 != native.ServerSPKISHA256 {
		t.Fatalf("writer and independent reader returned different public receipts: %v", err)
	}
	encoded, err := json.Marshal(observed)
	if err != nil || bytes.Contains(encoded, []byte("-----BEGIN")) || bytes.Contains(encoded, []byte("fixture-reader")) {
		t.Fatal("readback included credential or PEM material")
	}
}

func TestBaoDatabaseEnrollmentReadbackRejectsNativeDrift(t *testing.T) {
	for name, change := range map[string]func(*dbordereffect.OpenBaoDatabaseEnrollmentNativeReadback){
		"namespace replaced": func(n *dbordereffect.OpenBaoDatabaseEnrollmentNativeReadback) { n.ClosingNamespace["id"] = "new-id" },
		"issuer replaced":    func(n *dbordereffect.OpenBaoDatabaseEnrollmentNativeReadback) { n.ClosingIssuerPEM = "unverified" },
		"binding CAS removed": func(n *dbordereffect.OpenBaoDatabaseEnrollmentNativeReadback) {
			n.BindingConfig["cas_required"] = false
		},
		"earlier generation": func(n *dbordereffect.OpenBaoDatabaseEnrollmentNativeReadback) {
			n.Namespace["custom_metadata"] = map[string]any{"iori_database_generation": kindPKITestID(39)}
		},
		"ACL expanded": func(n *dbordereffect.OpenBaoDatabaseEnrollmentNativeReadback) {
			n.Roles[0].Policy["policy"] = `{"path":{"*":{"capabilities":["create"]}}}`
		},
		"role changed": func(n *dbordereffect.OpenBaoDatabaseEnrollmentNativeReadback) {
			n.Roles[3].Certificate["token_policies"] = []any{"root"}
		},
		"leaf replaced": func(n *dbordereffect.OpenBaoDatabaseEnrollmentNativeReadback) {
			n.Roles[1].Certificate["certificate"] = n.Roles[0].Certificate["certificate"]
		},
		"entity inherited": func(n *dbordereffect.OpenBaoDatabaseEnrollmentNativeReadback) {
			n.Roles[1].Entity["inherited_group_ids"] = []any{"unplanned-group"}
		},
		"expired evidence": func(n *dbordereffect.OpenBaoDatabaseEnrollmentNativeReadback) { n.ValidUntil = time.Now() },
	} {
		t.Run(name, func(t *testing.T) {
			desired, anchors, native := newBaoDatabaseEnrollmentNativeFixture(t)
			change(&native)
			result, err := VerifyBaoDatabaseEnrollmentReadback(desired.Scope, desired.Generation, anchors, native)
			if err == nil || result.Receipt.Version != 0 {
				t.Fatal("accepted an unconfirmed native enrollment")
			}
		})
	}
}

func newBaoDatabaseEnrollmentNativeFixture(t *testing.T) (DatabaseEnrollmentDesired, map[string]string, dbordereffect.OpenBaoDatabaseEnrollmentNativeReadback) {
	t.Helper()
	desired, anchors := databaseTokenTestEnrollment(t)
	names, err := dbordereffect.DatabaseEnrollmentNames(desired.Scope, desired.Generation)
	if err != nil {
		t.Fatal(err)
	}
	issuer := databaseEnrollmentIssuer(anchors)
	issuerPin := sha256.Sum256(issuer.RawSubjectPublicKeyInfo)
	roles, err := databaseEnrollmentRoles(names, desired.Certificates, issuer)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := databaseEnrollmentPlanDigest(roles)
	if err != nil {
		t.Fatal(err)
	}
	namespace := map[string]any{"path": names.Namespace + "/", "id": "native-namespace", "locked": false, "tainted": false,
		"custom_metadata": map[string]any{"iori_database_generation": desired.Generation, "iori_database_plan_sha256": digest,
			"iori_database_issuer_sha256": hex.EncodeToString(issuerPin[:])}}
	mount := func(accessor string) map[string]any {
		return map[string]any{"accessor": accessor, "type": "kv", "local": false,
			"options": map[string]any{"version": "2"}, "config": map[string]any{}}
	}
	now := time.Now().UTC()
	auth := "auth_cert_fixture"
	pem := anchors[kindD5BindingClientCA+".ca.crt"]
	native := dbordereffect.OpenBaoDatabaseEnrollmentNativeReadback{Namespace: namespace, ClosingNamespace: maps.Clone(namespace),
		PrimaryMount: mount("kv_primary"), BindingMount: mount("kv_binding"), AuthMount: map[string]any{"type": "cert", "local": false, "accessor": auth},
		PrimaryConfig: map[string]any{"cas_required": true}, BindingConfig: map[string]any{"cas_required": true},
		IssuerPEM: pem, ClosingIssuerPEM: pem, ServerSPKISHA256: sha256.Sum256([]byte("OpenBao serving peer")),
		ObservedAt: now, ValidUntil: now.Add(time.Second)}
	for i, role := range roles {
		policy, err := databaseEnrollmentPolicyDocument(role)
		if err != nil {
			t.Fatal(err)
		}
		id := kindPKITestID(i + 70)
		native.Roles[i] = dbordereffect.OpenBaoDatabaseEnrollmentNativeRole{Name: role.name,
			Certificate: map[string]any{"certificate": role.certificate, "allowed_common_names": []any{role.name}, "token_policies": []any{role.name},
				"token_no_default_policy": true, "token_type": "service", "token_num_uses": json.Number("0"), "token_period": json.Number("0"),
				"token_ttl": json.Number("30"), "token_max_ttl": json.Number("30"), "token_explicit_max_ttl": json.Number("30")},
			Policy: map[string]any{"policy": string(policy), "name": role.name, "cas_required": true},
			Entity: map[string]any{"id": id, "name": role.name, "disabled": false, "policies": []any{},
				"metadata": map[string]any{"iori_database_generation": desired.Generation, "iori_database_role": role.name},
				"aliases":  []any{map[string]any{"canonical_id": id, "name": role.name, "mount_accessor": auth}}}}
	}
	return desired, anchors, native
}

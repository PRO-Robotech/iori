// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package testopenbao

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"os"
	"reflect"
	"testing"
	"time"
)

func TestOpenBaoMetadataChildFromCertificateParent(t *testing.T) {
	binary := os.Getenv("IORI_OPENBAO_NATIVE_BINARY")
	if binary == "" {
		t.Skip("set IORI_OPENBAO_NATIVE_BINARY to run against isolated OpenBao 2.7.3")
	}
	b := start(t, binary)

	const (
		mount       = "fixture-db-binding"
		binding     = "test-installation/db-test-source"
		dataPath    = mount + "/data/" + binding
		subkeysPath = mount + "/subkeys/" + binding
		readPolicy  = "fixture-exact-metadata-read"
		readRole    = "fixture-exact-metadata-role"
		createPath  = "auth/token/create/" + readRole
		certMount   = "fixture-cert-parent"
		certRole    = "issuer"
		certPolicy  = "fixture-cert-issue-only"
	)
	b.admin(http.MethodPost, "sys/mounts/"+mount, map[string]any{"type": "kv", "options": map[string]string{"version": "2"}})
	b.admin(http.MethodPost, dataPath, map[string]any{
		"options": map[string]int{"cas": 0},
		"data":    map[string]string{"ca": "fixture-ca", "dsn": "fixture-dsn"},
	})
	b.admin(http.MethodPost, "sys/policies/acl/"+readPolicy, map[string]string{"policy": policyRules(subkeysPath, `"read"`)})
	b.admin(http.MethodPost, "auth/token/roles/"+readRole, map[string]any{
		"allowed_policies": []string{readPolicy}, "disallowed_policies": []string{"default"},
		"orphan": true, "renewable": false, "token_type": "service", "token_num_uses": 1,
		"token_no_default_policy": true, "token_explicit_max_ttl": "30s",
	})
	b.admin(http.MethodPost, "sys/policies/acl/"+certPolicy, map[string]string{"policy": policyRules(createPath, `"update"`)})
	b.admin(http.MethodPost, "sys/auth/"+certMount, map[string]string{"type": "cert"})
	certificate, certificatePEM := metadataClientCertificate(t)
	b.admin(http.MethodPost, "auth/"+certMount+"/certs/"+certRole, map[string]any{
		"certificate": certificatePEM, "token_policies": []string{certPolicy}, "token_no_default_policy": true,
		"token_type": "service", "token_num_uses": 0, "token_ttl": "30s", "token_explicit_max_ttl": "30s",
	})
	loginPath := "auth/" + certMount + "/login"
	loginRequest := map[string]string{"name": certRole}
	withoutCert, _ := b.call(http.MethodPost, loginPath, "", loginRequest)
	certLogin := *b
	certTransport := b.adminClient.Transport.(*http.Transport).Clone()
	certTransport.TLSClientConfig.Certificates = []tls.Certificate{certificate}
	certLogin.adminClient = &http.Client{Transport: certTransport, Timeout: b.adminClient.Timeout}
	t.Cleanup(certLogin.adminClient.CloseIdleConnections)
	loginStatus, login := certLogin.call(http.MethodPost, loginPath, "", loginRequest)
	noCertDenied := withoutCert == http.StatusBadRequest || withoutCert == http.StatusForbidden
	t.Logf("certificate_login=%t no_certificate_denied=%t", loginStatus == http.StatusOK, noCertDenied)
	if loginStatus != http.StatusOK || !noCertDenied {
		t.Fatal("native cert login did not require the enrolled client certificate")
	}
	certParent := b.requireString(login, "auth", "client_token")
	control := b.bindingRouteCredential("fixture-entityless-issue-only", createPath)
	fixture := &BindingIssuerFixture{Fixture: b}

	for _, tc := range []struct {
		name, token string
		hasEntity   bool
	}{
		{"cert_parent", certParent, true},
		{"entityless_parent", control.Token, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := b.admin(http.MethodPost, "auth/token/lookup", map[string]string{"token": tc.token})
			parentData, _ := parent["data"].(map[string]any)
			parentEntity, _ := parentData["entity_id"].(string)
			parentEntityPresent := parentEntity != ""
			fixture.checkCapabilities(tc.token, map[string]string{
				createPath: "update", dataPath: "deny", subkeysPath: "deny", "auth/token/create": "deny",
				"sys/policies/acl/" + readPolicy: "deny", "auth/token/roles/" + readRole: "deny",
			})

			create := func(ttl string) map[string]any {
				t.Helper()
				status, response := b.call(http.MethodPost, createPath, tc.token, map[string]any{
					"policies": []string{readPolicy}, "ttl": ttl, "explicit_max_ttl": ttl, "type": "service",
					"num_uses": 1, "renewable": false, "no_default_policy": true,
				})
				if status != http.StatusOK {
					t.Fatal("exact native child creation failed")
				}
				auth, ok := response["auth"].(map[string]any)
				if !ok {
					t.Fatal("native child creation omitted auth")
				}
				return auth
			}
			tokenFrom := func(auth map[string]any) string {
				t.Helper()
				return b.requireString(map[string]any{"auth": auth}, "auth", "client_token")
			}
			auth := create("5s")
			childEntity, hasEntityField := auth["entity_id"].(string)
			childEntityPresent := childEntity != ""
			childIdentityPolicies, hasIdentityArray := auth["identity_policies"].([]any)
			childNoIdentityPolicies := auth["identity_policies"] == nil || (hasIdentityArray && len(childIdentityPolicies) == 0)
			policies := []any{readPolicy}
			exactPolicy := reflect.DeepEqual(auth["policies"], policies) && reflect.DeepEqual(auth["token_policies"], policies)
			oneUse := auth["num_uses"] == float64(1)
			nonrenewable := auth["renewable"] == false
			orphan := auth["orphan"] == true
			service := auth["token_type"] == "service"
			lease, _ := auth["lease_duration"].(float64)
			bounded := lease > 0 && lease <= 5

			child := tokenFrom(auth)
			versionQuery := "?version=1"
			ok, body := b.call(http.MethodGet, subkeysPath+versionQuery, child, nil)
			bodyData, _ := body["data"].(map[string]any)
			subkeys, _ := bodyData["subkeys"].(map[string]any)
			metadata, _ := bodyData["metadata"].(map[string]any)
			exactSubkeys := ok == http.StatusOK && metadata["version"] == float64(1) &&
				reflect.DeepEqual(subkeys, map[string]any{"ca": nil, "dsn": nil})
			second, _ := b.call(http.MethodGet, subkeysPath+versionQuery, child, nil)
			adjacent, _ := b.call(http.MethodGet, subkeysPath+"-other"+versionQuery, tokenFrom(create("5s")), nil)
			secret, _ := b.call(http.MethodGet, dataPath+versionQuery, tokenFrom(create("5s")), nil)
			short := tokenFrom(create("1s"))
			time.Sleep(1500 * time.Millisecond)
			expired, _ := b.call(http.MethodGet, subkeysPath+versionQuery, short, nil)

			t.Logf("parent_entity_present=%t child_entity_present=%t child_entity_field_explicitly_empty=%t child_inherits_parent_entity=%t child_no_identity_policies=%t child_exact_policy_without_default=%t child_one_use=%t child_nonrenewable=%t child_orphan=%t child_service=%t child_ttl_bounded=%t child_expires_unused=%t exact_subkeys_v1_response=%t second_use_denied=%t adjacent_denied=%t data_denied=%t",
				parentEntityPresent, childEntityPresent, hasEntityField && !childEntityPresent, childEntityPresent && parentEntity == childEntity,
				childNoIdentityPolicies, exactPolicy, oneUse, nonrenewable, orphan, service, bounded,
				expired == http.StatusForbidden, exactSubkeys, second == http.StatusForbidden,
				adjacent == http.StatusForbidden, secret == http.StatusForbidden)
			if parentEntityPresent != tc.hasEntity || !hasEntityField || (!tc.hasEntity && childEntityPresent) || !childNoIdentityPolicies ||
				!exactPolicy || !oneUse || !nonrenewable || !orphan || !service || !bounded ||
				expired != http.StatusForbidden || !exactSubkeys || second != http.StatusForbidden ||
				adjacent != http.StatusForbidden || secret != http.StatusForbidden {
				t.Fatal("native metadata child did not retain the exact read-only one-use enrollment")
			}
		})
	}
}

func metadataClientCertificate(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("could not generate the disposable cert-auth key")
	}
	now := time.Now()
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fixture.metadata.issuer"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, public, key)
	if err != nil {
		t.Fatal("could not generate the disposable cert-auth leaf")
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, string(pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: der,
	}))
}

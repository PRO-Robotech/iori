// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package testopenbao

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

type databaseEnrollmentConfig struct {
	Namespace, Provisioner, OrderPrefix, AuthMount, KVMount, AuditInput string
}

type databaseEnrollmentFixture struct {
	*Fixture
	NamespaceID, MountAccessor, AuthMountAccessor, ProvisionerAccessor, AuditDevice, AuditHMAC string
	CertificateSPKI, ServerSPKI                                                                [sha256.Size]byte
	Credentials                                                                                map[string]BindingRouteCredential
	config                                                                                     databaseEnrollmentConfig
	policyVersion                                                                              int
}

// openDatabaseEnrollment starts disposable TLS OpenBao with an isolated
// Environment namespace, a real cert-auth session and no per-order roles or
// policies. Provider role and ACL readbacks use scoped observer credentials.
func openDatabaseEnrollment(t *testing.T, config databaseEnrollmentConfig) *databaseEnrollmentFixture {
	t.Helper()
	binary := os.Getenv("IORI_OPENBAO_NATIVE_BINARY")
	if binary == "" {
		t.Skip("set IORI_OPENBAO_NATIVE_BINARY to run against isolated OpenBao 2.7.3")
	}
	dir := t.TempDir()
	auditFile := filepath.Join(dir, "audit.hcl")
	const auditConfig = `audit "file" %q {
  options {
    file_path = %q
    log_raw = "false"
    hmac_accessor = "true"
  }
}
`
	err := os.WriteFile(auditFile, fmt.Appendf(nil, auditConfig, bindingAuditDevice, filepath.Join(dir, "audit.jsonl")), 0o600)
	if err != nil {
		t.Fatal("could not create disposable audit device settings")
	}
	b := start(t, binary, "-config="+auditFile)
	b.Endpoint = vaultkv.Endpoint{Origin: b.origin, KVMount: config.KVMount, Namespace: config.Namespace, AuthMode: vaultkv.AuthProtectedOAuth}
	parent, child, ok := strings.Cut(config.Namespace, "/")
	if !ok || parent == "" || child == "" || strings.Contains(child, "/") {
		t.Fatal("invalid database enrollment namespace")
	}
	b.admin(http.MethodPost, "sys/namespaces/"+parent, map[string]any{})
	status, namespace := b.callWithHeaders(http.MethodPost, "sys/namespaces/"+child, b.root, map[string]any{},
		http.Header{"X-Vault-Namespace": []string{parent}})
	if status != http.StatusOK {
		t.Fatalf("isolated child namespace creation failed with status %d", status)
	}
	f := &databaseEnrollmentFixture{Fixture: b, config: config, NamespaceID: b.requireString(namespace, "data", "id"),
		ServerSPKI: b.readBindingServerPin(), AuditDevice: bindingAuditDevice, Credentials: make(map[string]BindingRouteCredential)}
	f.AuditHMAC = b.requireString(b.admin(http.MethodPost, "sys/audit-hash/"+bindingAuditDevice, map[string]string{"input": config.AuditInput}), "data", "hash")
	f.adminNamespace(http.MethodPost, "sys/auth/"+config.AuthMount, map[string]string{"type": "cert"})
	authMountPath := "sys/mounts/auth/" + config.AuthMount
	f.AuthMountAccessor = b.requireString(f.adminNamespace(http.MethodGet, authMountPath, nil), "data", "accessor")
	f.adminNamespace(http.MethodPost, "sys/mounts/"+config.KVMount, map[string]any{"type": "kv", "options": map[string]string{"version": "2"}})
	mount := f.adminNamespace(http.MethodGet, "sys/mounts/"+config.KVMount, nil)
	f.MountAccessor = b.requireString(mount, "data", "accessor")
	f.setPolicy(config.OrderPrefix)
	certificate, certificatePEM := metadataClientCertificate(t)
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		t.Fatal("invalid disposable installer certificate")
	}
	f.CertificateSPKI = sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	rolePath := "auth/" + config.AuthMount + "/certs/" + config.Provisioner
	f.adminNamespace(http.MethodPost, rolePath, map[string]any{
		"certificate": certificatePEM, "token_policies": []string{config.Provisioner}, "token_no_default_policy": true,
		"token_type": "service", "token_num_uses": 0, "token_ttl": "30s", "token_max_ttl": "30s", "token_explicit_max_ttl": "30s",
	})
	transport := b.adminClient.Transport.(*http.Transport).Clone()
	transport.TLSClientConfig = transport.TLSClientConfig.Clone()
	transport.TLSClientConfig.Certificates = []tls.Certificate{certificate}
	login := *b
	login.adminClient = &http.Client{Transport: transport, Timeout: time.Second}
	t.Cleanup(login.adminClient.CloseIdleConnections)
	status, response := login.callWithHeaders(http.MethodPost, "auth/"+config.AuthMount+"/login", "",
		map[string]string{"name": config.Provisioner}, http.Header{"X-Vault-Namespace": []string{config.Namespace}})
	if status != http.StatusOK {
		t.Fatalf("isolated installer cert login failed with status %d", status)
	}
	f.ProvisionerAccessor = b.requireString(response, "auth", "accessor")
	f.EntityID = b.requireString(response, "auth", "entity_id")
	for i, spec := range []struct{ path, capability string }{
		{authMountPath, `"read", "sudo"`},
		{rolePath, `"read"`},
		{"sys/policies/acl/" + config.Provisioner, `"read"`},
		{"auth/token/lookup-accessor", `"update"`},
		{"sys/mounts/" + config.KVMount, `"read"`},
	} {
		policyName := fmt.Sprintf("fixture-enrollment-readback-%d", i)
		f.adminNamespace(http.MethodPost, "sys/policies/acl/"+policyName, map[string]string{"policy": policyRules(spec.path, spec.capability)})
		started := time.Now()
		response := f.adminNamespace(http.MethodPost, "auth/token/create", map[string]any{"policies": []string{policyName},
			"no_default_policy": true, "ttl": "30s", "renewable": false})
		f.Credentials[spec.path] = BindingRouteCredential{Path: spec.path, Token: b.requireString(response, "auth", "client_token"), ExpiresAt: started.Add(30 * time.Second)}
	}
	f.Credentials["sys/audit-hash/"+bindingAuditDevice] = b.bindingRouteCredential("fixture-enrollment-audit", "sys/audit-hash/"+bindingAuditDevice)
	return f
}

// ChangeEnrollmentPolicy replaces the installed configuration with one that
// cannot provision the enrolled order prefix.
func (f *databaseEnrollmentFixture) ChangeEnrollmentPolicy() { f.setPolicy("fixture-other-order-") }

func (f *databaseEnrollmentFixture) RevokeProvisioner() {
	f.adminNamespace(http.MethodPost, "auth/token/revoke-accessor", map[string]string{"accessor": f.ProvisionerAccessor})
}

func (f *databaseEnrollmentFixture) setPolicy(orderPrefix string) {
	f.t.Helper()
	paths := make(map[string]any)
	for _, prefix := range []string{"auth/token/roles/", "sys/policies/acl/"} {
		paths[prefix+orderPrefix+"*"] = map[string]any{"capabilities": []string{"read", "update"}}
	}
	doc, err := json.Marshal(map[string]any{"path": paths})
	if err != nil {
		f.t.Fatal("could not encode isolated provisioning policy")
	}
	cas := f.policyVersion
	if cas == 0 {
		cas = -1
	}
	f.adminNamespace(http.MethodPost, "sys/policies/acl/"+f.config.Provisioner,
		map[string]any{"policy": string(doc), "cas_required": true, "cas": cas})
	f.policyVersion++
}

func (f *databaseEnrollmentFixture) adminNamespace(method, route string, value any) map[string]any {
	f.t.Helper()
	status, data := f.callWithHeaders(method, route, f.root, value, http.Header{"X-Vault-Namespace": []string{f.config.Namespace}})
	if status != http.StatusOK && status != http.StatusNoContent {
		f.t.Fatalf("isolated enrollment control API %s %s returned %d", method, route, status)
	}
	return data
}

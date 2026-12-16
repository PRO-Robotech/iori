// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const (
	kindPKIRootMount = "pki-root"
	kindPKIRootName  = "Iori Kind Root CA"
	kindPKIRootTTL   = 365 * 24 * time.Hour
	kindPKICATTL     = 90 * 24 * time.Hour
	kindPKILeafTTL   = "24h"
)

type kindPKIRole struct {
	name      string
	namespace string
	service   string
	uri       string
}

var kindPKIRoles = [...]kindPKIRole{
	{name: "kaname-server", namespace: "prt-kaname", service: "kaname"},
	{name: "kaname-internal", namespace: "prt-iori", uri: "spiffe://kaname.local/ns/prt-iori/sa/kacho-api-gateway"},
	{name: "kaname-login-edge", namespace: "prt-kaname", uri: "spiffe://kaname.local/ns/prt-kaname/sa/kacho-api-gateway"},
	{name: "iori-server", namespace: "prt-iori", service: "iori-api"},
	{name: "openbao-server", namespace: "prt-openbao", service: "openbao"},
}

type kindPKIResponse[T any] struct {
	Data T `json:"data"`
}

type kindPKIIssuerData struct {
	Certificate string          `json:"certificate"`
	IssuingCA   string          `json:"issuing_ca"`
	Chain       []string        `json:"ca_chain"`
	IssuerID    string          `json:"issuer_id"`
	KeyID       string          `json:"key_id"`
	PrivateKey  json.RawMessage `json:"private_key"`
}

// prepareKindPKI is part of first initialization, while the initial system
// token is still available. It returns only the verified public trust anchors.
func (b baoClient) prepareKindPKI(ctx context.Context, token string) (map[string]string, error) {
	if err := b.mountKindPKI(ctx, token, kindPKIRootMount, kindPKIRootTTL); err != nil {
		return nil, err
	}
	var rootResponse kindPKIResponse[kindPKIIssuerData]
	if err := b.writeKindPKI(ctx, token, kindPKIRootMount+"/root/generate/internal", map[string]any{
		"common_name": kindPKIRootName, "issuer_name": "kind-root", "key_type": "ec", "key_bits": 256,
		"format": "pem", "ttl": kindPKIRootTTL.String(), "max_path_length": 1, "exclude_cn_from_sans": true,
	}, &rootResponse); err != nil {
		return nil, err
	}
	root := rootResponse.Data
	defer clear(root.PrivateKey)
	rootCA, err := parseKindPKICA(root.Certificate, kindPKIRootName, kindPKIRootTTL, 1)
	if err != nil || len(root.PrivateKey) != 0 || !entityID.MatchString(root.IssuerID) || !entityID.MatchString(root.KeyID) ||
		!sameKindPKICert(root.IssuingCA, rootCA) || !bytes.Equal(rootCA.RawIssuer, rootCA.RawSubject) || rootCA.CheckSignatureFrom(rootCA) != nil {
		return nil, errors.New("invalid OpenBao Kind root CA")
	}

	rootPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootCA.Raw}))
	anchors := map[string]string{"root.crt": rootPEM}
	keys := map[[sha256.Size]byte]bool{sha256.Sum256(rootCA.RawSubjectPublicKeyInfo): true}
	for _, role := range kindPKIRoles {
		mount := "pki-" + role.name
		if err := b.mountKindPKI(ctx, token, mount, kindPKICATTL); err != nil {
			return nil, err
		}
		intermediate, err := b.prepareKindIntermediate(ctx, token, mount, root.IssuerID, rootCA, rootPEM, keys)
		if err != nil {
			return nil, fmt.Errorf("OpenBao Kind %s: %w", role.name, err)
		}
		if err := b.configureKindPKILeaf(ctx, token, mount, role, intermediate.IssuerID); err != nil {
			return nil, err
		}
		anchors[role.name+".ca.crt"] = intermediate.Certificate
	}
	return anchors, nil
}

func (b baoClient) mountKindPKI(ctx context.Context, token, mount string, ttl time.Duration) error {
	return b.writeKindPKI(ctx, token, "sys/mounts/"+mount, map[string]any{
		"type": "pki", "config": map[string]string{"max_lease_ttl": ttl.String()},
	}, nil)
}

func (b baoClient) prepareKindIntermediate(
	ctx context.Context, token, mount, rootID string, root *x509.Certificate, rootPEM string, keys map[[sha256.Size]byte]bool,
) (kindPKIIssuerData, error) {
	name := "Iori Kind " + strings.TrimPrefix(mount, "pki-") + " CA"
	var generated kindPKIResponse[struct {
		CSR        string          `json:"csr"`
		KeyID      string          `json:"key_id"`
		PrivateKey json.RawMessage `json:"private_key"`
	}]
	if err := b.writeKindPKI(ctx, token, mount+"/intermediate/generate/internal", map[string]any{
		"common_name": name, "key_type": "ec", "key_bits": 256, "format": "pem", "exclude_cn_from_sans": true,
	}, &generated); err != nil {
		return kindPKIIssuerData{}, err
	}
	defer clear(generated.Data.PrivateKey)
	csrDER := decodeKindPKIPEM(generated.Data.CSR, "CERTIFICATE REQUEST")
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil || len(generated.Data.PrivateKey) != 0 || !entityID.MatchString(generated.Data.KeyID) ||
		!kindPKISubject(csr.RawSubject, name) || len(csr.Extensions) != 0 || !kindPKIP256(csr.PublicKey) || csr.CheckSignature() != nil {
		return kindPKIIssuerData{}, errors.New("invalid intermediate CA certificate request")
	}
	keyHash := sha256.Sum256(csr.RawSubjectPublicKeyInfo)
	if keys[keyHash] {
		return kindPKIIssuerData{}, errors.New("reused intermediate CA key")
	}

	var signed kindPKIResponse[kindPKIIssuerData]
	path := kindPKIRootMount + "/issuer/" + rootID + "/sign-intermediate"
	if err := b.writeKindPKI(ctx, token, path, map[string]any{
		"csr": generated.Data.CSR, "common_name": name, "use_csr_values": false, "exclude_cn_from_sans": true,
		"format": "pem", "ttl": kindPKICATTL.String(), "max_path_length": 0,
	}, &signed); err != nil {
		return kindPKIIssuerData{}, err
	}
	defer clear(signed.Data.PrivateKey)
	cert, err := parseKindPKICA(signed.Data.Certificate, name, kindPKICATTL, 0)
	if err != nil || len(signed.Data.PrivateKey) != 0 || !bytes.Equal(cert.RawSubjectPublicKeyInfo, csr.RawSubjectPublicKeyInfo) ||
		!bytes.Equal(cert.RawIssuer, root.RawSubject) || !bytes.Equal(cert.AuthorityKeyId, root.SubjectKeyId) ||
		cert.NotBefore.Before(root.NotBefore) || !cert.NotAfter.Before(root.NotAfter) || cert.CheckSignatureFrom(root) != nil ||
		!sameKindPKICert(signed.Data.IssuingCA, root) || !kindPKIChain(signed.Data.Chain, cert, root) {
		return kindPKIIssuerData{}, errors.New("invalid signed intermediate CA certificate")
	}

	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	var imported kindPKIResponse[struct {
		IssuerIDs       []string          `json:"imported_issuers"`
		ImportedKeys    []string          `json:"imported_keys"`
		ExistingIssuers []string          `json:"existing_issuers"`
		Mapping         map[string]string `json:"mapping"`
	}]
	if err := b.writeKindPKI(ctx, token, mount+"/intermediate/set-signed", map[string]any{
		"certificate": certPEM + rootPEM,
	}, &imported); err != nil {
		return kindPKIIssuerData{}, err
	}
	importData := imported.Data
	if len(importData.IssuerIDs) != 2 || len(importData.Mapping) != 2 || len(importData.ImportedKeys) != 0 || len(importData.ExistingIssuers) != 0 {
		return kindPKIIssuerData{}, errors.New("unexpected intermediate CA import result")
	}
	var issuerID string
	for _, id := range importData.IssuerIDs {
		keyID, exists := importData.Mapping[id]
		if !entityID.MatchString(id) || !exists || (keyID != "" && keyID != generated.Data.KeyID) {
			return kindPKIIssuerData{}, errors.New("unexpected imported CA issuer binding")
		}
		if keyID == generated.Data.KeyID {
			if issuerID != "" {
				return kindPKIIssuerData{}, errors.New("ambiguous imported intermediate CA issuer")
			}
			issuerID = id
		}
	}
	if issuerID == "" {
		return kindPKIIssuerData{}, errors.New("imported intermediate CA lacks its internal key")
	}
	if err := b.writeKindPKI(ctx, token, mount+"/config/issuers", map[string]any{
		"default": issuerID, "default_follows_latest_issuer": false,
	}, nil); err != nil {
		return kindPKIIssuerData{}, err
	}
	var stored kindPKIResponse[kindPKIIssuerData]
	if err := b.call(ctx, http.MethodGet, mount+"/issuer/default", token, nil, &stored); err != nil {
		return kindPKIIssuerData{}, err
	}
	defer clear(stored.Data.PrivateKey)
	if len(stored.Data.PrivateKey) != 0 || stored.Data.IssuerID != issuerID || stored.Data.KeyID != generated.Data.KeyID ||
		!sameKindPKICert(stored.Data.Certificate, cert) || !kindPKIChain(stored.Data.Chain, cert, root) {
		return kindPKIIssuerData{}, errors.New("unexpected persisted intermediate CA")
	}
	keys[keyHash] = true
	return kindPKIIssuerData{Certificate: certPEM, IssuerID: issuerID}, nil
}

func (b baoClient) configureKindPKILeaf(ctx context.Context, token, mount string, role kindPKIRole, issuerID string) error {
	dnsNames, uris := []string{}, []string{}
	if role.service != "" {
		serviceName := role.service + "." + role.namespace + ".svc"
		dnsNames = []string{role.service, serviceName, serviceName + ".cluster.local"}
	} else {
		uris = []string{role.uri}
	}
	if err := b.writeKindPKI(ctx, token, mount+"/roles/"+role.name, map[string]any{
		"issuer_ref": issuerID, "ttl": kindPKILeafTTL, "max_ttl": kindPKILeafTTL,
		"key_type": "ec", "key_bits": 256, "key_usage": []string{"DigitalSignature"},
		"require_cn": false, "use_csr_common_name": false, "use_csr_sans": false,
		"allow_any_name": false, "allow_localhost": false, "allow_token_displayname": false,
		"allow_bare_domains": len(dnsNames) != 0, "allowed_domains": dnsNames, "allowed_domains_template": false,
		"allow_subdomains": false, "allow_glob_domains": false, "allow_wildcard_certificates": false, "enforce_hostnames": true,
		"allow_ip_sans": false, "allowed_uri_sans": uris, "allowed_uri_sans_template": false, "allowed_other_sans": []string{},
		"server_flag": role.service != "", "client_flag": role.service == "", "code_signing_flag": false, "email_protection_flag": false,
		"basic_constraints_valid_for_non_ca": true, "generate_lease": false, "not_before_bound": "forbid", "not_after_bound": "forbid",
	}, nil); err != nil {
		return err
	}

	name := "bao-" + role.name
	policy, err := kindPKIIssuerPolicy(mount+"/sign/"+role.name, dnsNames, role.uri)
	if err != nil {
		return err
	}
	if err := b.writeKindPKI(ctx, token, "sys/policies/acl/"+name, map[string]any{"policy": policy}, nil); err != nil {
		return err
	}
	return b.writeKindPKI(ctx, token, "auth/k8s-kind/role/"+name, map[string]any{
		"bound_service_account_names": []string{name}, "bound_service_account_namespaces": []string{role.namespace},
		"audience": "vault://" + role.namespace + "/" + name, "token_policies": []string{name},
		"token_type": "batch", "token_ttl": "1m", "token_max_ttl": "1m", "token_no_default_policy": true,
	}, nil)
}

// cert-manager sends CSR names separately. Validate those fields in the ACL
// because a legacy PKI role matches email SAN domains against allowed_domains.
func kindPKIIssuerPolicy(path string, dnsNames []string, uri string) (string, error) {
	type rule struct {
		Capabilities []string            `json:"capabilities"`
		Required     []string            `json:"required_parameters,omitempty"`
		Allowed      map[string][]string `json:"allowed_parameters,omitempty"`
	}
	allowed := map[string][]string{
		"csr": {}, "ttl": {}, "common_name": {""}, "ip_sans": {""},
		"alt_names": {""}, "uri_sans": {""}, "exclude_cn_from_sans": {"true"},
	}
	requiredName := "uri_sans"
	if len(dnsNames) != 0 {
		requiredName = "alt_names"
		allowed["alt_names"] = kindPKIDNSLists(dnsNames)
	} else {
		allowed["uri_sans"] = []string{uri}
	}
	policy := struct {
		Paths map[string]rule `json:"path"`
	}{
		Paths: map[string]rule{
			path:         {Capabilities: []string{"update"}, Required: []string{"csr", requiredName}, Allowed: allowed},
			"sys/health": {Capabilities: []string{"read"}},
		},
	}
	data, err := json.Marshal(policy)
	if err != nil {
		return "", errors.New("cannot encode OpenBao Kind PKI policy")
	}
	return string(data), nil
}

// OpenBao's ACL matches the literal comma-separated value. The Certificate
// spec may request any nonempty subset of the three approved names in any order.
func kindPKIDNSLists(names []string) []string {
	var lists []string
	for _, first := range names {
		lists = append(lists, first)
		for _, second := range names {
			if second == first {
				continue
			}
			pair := first + "," + second
			lists = append(lists, pair)
			for _, third := range names {
				if third != first && third != second {
					lists = append(lists, pair+","+third)
				}
			}
		}
	}
	return lists
}

func (b baoClient) writeKindPKI(ctx context.Context, token, path string, fields map[string]any, out any) error {
	body, err := json.Marshal(fields)
	if err != nil {
		return errors.New("cannot encode OpenBao Kind PKI request")
	}
	return b.call(ctx, http.MethodPost, path, token, body, out)
}

func decodeKindPKIPEM(data, kind string) []byte {
	data = strings.TrimSpace(data)
	if !strings.HasPrefix(data, "-----BEGIN "+kind+"-----") {
		return nil
	}
	block, rest := pem.Decode([]byte(data))
	if block == nil || block.Type != kind || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil
	}
	return block.Bytes
}

func parseKindPKICA(data, name string, ttl time.Duration, pathLen int) (*x509.Certificate, error) {
	now := time.Now()
	cert, err := trustedKindCA(data, name, ttl, pathLen, now)
	if err != nil {
		return nil, err
	}
	const skew = 2 * time.Minute
	if cert.NotBefore.Before(now.Add(-skew)) || cert.NotAfter.Sub(now) < ttl-skew {
		return nil, errors.New("unexpected CA certificate lifetime at creation")
	}
	return cert, nil
}

func trustedKindCA(data, name string, ttl time.Duration, pathLen int, now time.Time) (*x509.Certificate, error) {
	cert, err := x509.ParseCertificate(decodeKindPKIPEM(data, "CERTIFICATE"))
	if err != nil {
		return nil, errors.New("invalid CA certificate encoding")
	}
	const skew = 2 * time.Minute
	if !kindPKISubject(cert.RawSubject, name) || !kindPKIP256(cert.PublicKey) || cert.SignatureAlgorithm != x509.ECDSAWithSHA256 ||
		!cert.IsCA || !cert.BasicConstraintsValid || cert.MaxPathLen != pathLen || cert.MaxPathLenZero != (pathLen == 0) ||
		cert.KeyUsage&x509.KeyUsageCertSign == 0 || cert.KeyUsage&x509.KeyUsageCRLSign == 0 ||
		len(cert.ExtKeyUsage) != 0 || len(cert.UnknownExtKeyUsage) != 0 || len(cert.UnhandledCriticalExtensions) != 0 ||
		len(cert.SubjectKeyId) == 0 || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) ||
		cert.NotAfter.Sub(cert.NotBefore) > ttl+skew {
		return nil, errors.New("unexpected CA certificate constraints")
	}
	for _, extension := range cert.Extensions {
		if extension.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
			return nil, errors.New("unexpected CA subject alternative name")
		}
	}
	return cert, nil
}

func kindPKISubject(subject []byte, commonName string) bool {
	expected, err := asn1.Marshal(pkix.Name{CommonName: commonName}.ToRDNSequence())
	return err == nil && bytes.Equal(subject, expected)
}

func kindPKIP256(key any) bool {
	public, ok := key.(*ecdsa.PublicKey)
	return ok && public.Curve == elliptic.P256()
}

func sameKindPKICert(data string, cert *x509.Certificate) bool {
	return bytes.Equal(decodeKindPKIPEM(data, "CERTIFICATE"), cert.Raw)
}

func kindPKIChain(chain []string, intermediate, root *x509.Certificate) bool {
	return len(chain) == 2 && sameKindPKICert(chain[0], intermediate) && sameKindPKICert(chain[1], root)
}

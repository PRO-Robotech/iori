// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

// OpenBaoDatabaseDataProbe describes one read-only native GET. Credential
// issuance is separately authorized for this literal path and namespace. The
// proof credential has no data read, cert login or policy management rights.
type OpenBaoDatabaseDataProbe struct {
	Pin   OpenBaoDatabaseDataFencePin
	Vault vaultkv.Endpoint
	Path  string
}

type openBaoDatabaseDataProbes struct {
	issuer      *openBaoDatabaseDataIssuer
	pin         OpenBaoDatabaseDataFencePin
	tokenHashes map[[sha256.Size]byte]bool
}

func openBaoDatabaseDataProbeClient(cfg OpenBaoDatabaseDataIssuerConfig) *http.Client {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	return &http.Client{Timeout: cfg.Timeout, Transport: &http.Transport{
		DialContext: (&net.Dialer{Timeout: cfg.Timeout}).DialContext,
		TLSClientConfig: &tls.Config{RootCAs: cfg.RootCAs.Clone(), MinVersion: tls.VersionTLS13,
			VerifyConnection: func(state tls.ConnectionState) error {
				if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
					sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != cfg.ServerSPKISHA256 {
					return ErrUnavailable
				}
				return nil
			}},
		TLSHandshakeTimeout: cfg.Timeout, ResponseHeaderTimeout: cfg.Timeout, MaxResponseHeaderBytes: 32 << 10,
		DisableCompression: true, DisableKeepAlives: true, Protocols: protocols,
	}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (p *openBaoDatabaseDataProbes) verify(ctx context.Context) bool {
	pin := p.pin
	vault := pin.Vault
	entry := pin.Enrollment
	parent, child, _ := strings.Cut(vault.Namespace, "/")
	parentVault := vault
	parentVault.Namespace = parent
	namespace := p.read(ctx, parentVault, "sys/namespaces/"+child, "system")
	labels, _ := namespace["custom_metadata"].(map[string]any)
	if parent != databaseidentity.OpenBaoParentNamespace || namespace["id"] != entry.Enrollment.NamespaceID ||
		namespace["path"] != vault.Namespace+"/" || namespace["locked"] != false || namespace["tainted"] != false ||
		labels["iori_database_generation"] != entry.Enrollment.Generation {
		return false
	}
	kv := p.read(ctx, vault, "sys/mounts/"+vault.KVMount, "system")
	options, _ := kv["options"].(map[string]any)
	if kv["type"] != "kv" || kv["local"] != false || kv["accessor"] != entry.Enrollment.MountAccessor || options["version"] != "2" {
		return false
	}
	mountName, authType, rolePath := OpenBaoDatabaseDataAuthMount, "cert", "certs/"
	kubernetes := entry.Kubernetes != (OpenBaoDatabaseDataKubernetesIdentity{})
	if kubernetes {
		mountName, authType, rolePath = OpenBaoDatabaseDataKubernetesMount, "kubernetes", "role/"
	}
	mount := p.read(ctx, vault, "sys/mounts/auth/"+mountName, "system")
	config, _ := mount["config"].(map[string]any)
	if mount["type"] != authType || mount["local"] != false || mount["accessor"] != entry.AuthMountAccessor ||
		(config["token_type"] != "service" && config["token_type"] != "default-service") {
		return false
	}
	if kubernetes {
		authConfig := p.read(ctx, vault, "auth/"+mountName+"/config", authType)
		if !OpenBaoDatabaseDataKubernetesConfigMatches(authConfig, entry.Kubernetes.KubernetesCASHA256) {
			return false
		}
	} else if config["case_sensitive_alias"] != true {
		return false
	}
	role := p.read(ctx, vault, "auth/"+mountName+"/"+rolePath+pin.Role, authType)
	if (kubernetes && !OpenBaoDatabaseDataKubernetesRoleMatches(role, pin.Role, entry.Kubernetes.Audience)) ||
		(!kubernetes && !exactOpenBaoDatabaseDataCertificate(role, pin)) {
		return false
	}
	policy := p.read(ctx, vault, openBaoBindingPolicyReadPath+pin.Role, "system")
	policyPath := pin.Path
	if kubernetes {
		policyPath = OpenBaoDatabaseDataKubernetesPolicyPath(policyPath)
	}
	policyRead := OpenBaoBindingIssuerEnrollment{Read: OpenBaoBindingRead{Path: policyPath}, Policy: pin.Role}
	version, expires, valid := exactOpenBaoMetadataPolicy(policy, policyRead)
	if !valid || policy["cas_required"] != true || version != entry.PolicyVersion || !expires.Equal(entry.PolicyExpiresAt) {
		return false
	}
	entity := p.read(ctx, vault, "identity/entity/id/"+entry.EntityID, "identity")
	return exactOpenBaoDatabaseDataEntity(entity, pin) && ctx.Err() == nil
}

func (p *openBaoDatabaseDataProbes) read(ctx context.Context, vault vaultkv.Endpoint, path, mountType string) map[string]any {
	started := time.Now()
	if ctx.Err() != nil {
		return nil
	}
	credential, err := p.issuer.config.ReadCredential(ctx, OpenBaoDatabaseDataProbe{Pin: p.pin, Vault: vault, Path: path})
	if err != nil || ctx.Err() != nil || credential.Vault != vault || credential.Path != path || !time.Now().Before(credential.ExpiresAt) ||
		credential.ExpiresAt.After(started.Add(maxOpenBaoDatabaseDataTokenTTL)) || !p.useToken(credential.Token) {
		return nil
	}
	return p.issuer.probe.readNative(ctx, credential, mountType)
}

func (p *openBaoDatabaseDataProbes) useToken(token string) bool {
	if len(token) > maxOpenBaoDatabaseDataToken || !openBaoMetadataToken.MatchString(token) {
		return false
	}
	fingerprint := sha256.Sum256([]byte(token))
	if p.tokenHashes[fingerprint] {
		return false
	}
	p.tokenHashes[fingerprint] = true
	return true
}

func exactOpenBaoDatabaseDataCertificate(data map[string]any, pin OpenBaoDatabaseDataFencePin) bool {
	cert, _ := data["certificate"].(string)
	block, tail := pem.Decode([]byte(cert))
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(tail)) != 0 ||
		sha256.Sum256(block.Bytes) != pin.Enrollment.CertificateSHA256 || data["display_name"] != pin.Role ||
		!openBaoBindingExactlyPolicy(data["allowed_common_names"], pin.Role) || !openBaoBindingExactlyPolicy(data["token_policies"], pin.Role) ||
		data["token_no_default_policy"] != true || data["token_type"] != "service" || data["token_num_uses"] != json.Number("1") ||
		data["token_period"] != json.Number("0") || !openBaoDatabaseDataEmptyLists(data, "allowed_names", "allowed_dns_sans", "allowed_email_sans",
		"allowed_uri_sans", "allowed_organizational_units", "required_extensions", "allowed_metadata_extensions", "token_bound_cidrs", "bound_cidrs", "ocsp_servers_override") {
		return false
	}
	if legacy := data["policies"]; legacy != nil && !openBaoBindingExactlyPolicy(legacy, pin.Role) {
		return false
	}
	for _, key := range []string{"token_ttl", "token_max_ttl", "token_explicit_max_ttl"} {
		seconds, valid := openBaoBindingEnrollmentInt(data[key])
		if !valid || seconds != int64(pin.Enrollment.TokenTTL/time.Second) {
			return false
		}
	}
	for _, key := range []string{"token_strictly_bind_ip", "ocsp_enabled", "ocsp_fail_open", "ocsp_query_all_servers"} {
		if value := data[key]; value != nil && value != false {
			return false
		}
	}
	return data["ocsp_ca_certificates"] == nil || data["ocsp_ca_certificates"] == ""
}

func exactOpenBaoDatabaseDataEntity(data map[string]any, pin OpenBaoDatabaseDataFencePin) bool {
	entry := pin.Enrollment
	aliases, _ := data["aliases"].([]any)
	metadata, _ := data["metadata"].(map[string]any)
	if data["id"] != entry.EntityID || data["disabled"] != false || len(aliases) != 1 ||
		metadata["iori_database_generation"] != entry.Enrollment.Generation ||
		!openBaoDatabaseDataEmptyLists(data, "policies", "group_ids", "direct_group_ids", "inherited_group_ids", "merged_entity_ids") {
		return false
	}
	alias, _ := aliases[0].(map[string]any)
	name, aliasName, mount, authType := pin.Role, pin.Role, OpenBaoDatabaseDataAuthMount, "cert"
	if k := entry.Kubernetes; k != (OpenBaoDatabaseDataKubernetesIdentity{}) {
		if len(metadata) != 3 || metadata["iori_database_service_account_uid"] != k.ServiceAccountUID ||
			metadata[OpenBaoDatabaseDataMountMetadata] != pin.Vault.KVMount {
			return false
		}
		name, aliasName, mount, authType = k.EntityName(), k.ServiceAccountUID, OpenBaoDatabaseDataKubernetesMount, "kubernetes"
	} else if metadata["iori_database_role"] != pin.Role {
		return false
	}
	return data["name"] == name && alias["id"] == entry.AliasID && alias["name"] == aliasName && alias["canonical_id"] == entry.EntityID &&
		alias["mount_accessor"] == entry.AuthMountAccessor && alias["mount_type"] == authType && alias["local"] == false &&
		alias["mount_path"] == "auth/"+mount+"/" && openBaoBindingEmptyArray(alias["merged_from_canonical_ids"])
}

func openBaoDatabaseDataEmptyLists(data map[string]any, keys ...string) bool {
	for _, key := range keys {
		if !openBaoBindingEmptyArray(data[key]) {
			return false
		}
	}
	return true
}

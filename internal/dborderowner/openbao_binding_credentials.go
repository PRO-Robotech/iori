// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"mime"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

// OpenBaoBindingCertificate pins one certificate auth role and its native
// identity and policy. The installer gives that policy exactly one permitted
// operation. Role and Policy are the login role and its token policy.
type OpenBaoBindingCertificate struct {
	Role        string
	Policy      string
	EntityID    string
	Certificate tls.Certificate
}

type OpenBaoBindingCredentialEnrollment struct {
	Enrollment OpenBaoBindingIssuerEnrollment
	RoleRead   OpenBaoBindingCertificate
	PolicyRead OpenBaoBindingCertificate
	Issue      OpenBaoBindingCertificate
}

// OpenBaoBindingCredentialsConfig names the active authority and a dedicated
// cert authentication mount. Each reader role permits one use and its policy
// must allow only read on the corresponding native path. Each Issue role
// permits child creation and its policy must allow only update on the exact
// create-role path. Enroll roles with a hard native TTL of at most 30 seconds,
// no default policy, and no entity or group policies on their identities.
// Neither login replies nor this client establish the installation's ACL fence.
type OpenBaoBindingCredentialsConfig struct {
	Scope Scope
	// Enrollment pins the child namespace identity for Environment-scoped credentials.
	Enrollment       databaseidentity.OpenBaoEnrollment
	Vault            vaultkv.Endpoint
	VaultPathPrefix  string
	RootCAs          *x509.CertPool
	ServerSPKISHA256 [sha256.Size]byte
	Timeout          time.Duration
	AuthMount        string
	MountRead        OpenBaoBindingCertificate
	Enrollments      []OpenBaoBindingCredentialEnrollment
}

type OpenBaoBindingCredentials struct {
	vault       vaultkv.Endpoint
	endpoint    string
	mountReader openBaoBindingCertLogin
	bindings    map[OpenBaoBindingIssuerEnrollment]openBaoBindingLogins
}

type openBaoBindingLogins struct {
	role, policy, issue openBaoBindingCertLogin
}

type openBaoBindingCertLogin struct {
	role, policy, entity, commonName string
	expiresAt                        time.Time
	http                             *http.Client
}

func NewOpenBaoBindingCredentials(cfg OpenBaoBindingCredentialsConfig) (*OpenBaoBindingCredentials, error) {
	origin, err := ioriclient.NormalizeOrigin(cfg.Vault.Origin)
	mount := cfg.Vault.KVMount
	relative, exactPrefix := strings.CutPrefix(cfg.VaultPathPrefix, mount+"/data/")
	first, _, _ := strings.Cut(mount, "/")
	registry := Config{Scope: cfg.Scope, Vault: cfg.Vault, VaultPathPrefix: cfg.VaultPathPrefix}
	if err != nil || origin != cfg.Vault.Origin || cfg.Vault.Validate() != nil || cfg.Vault.AuthMode != vaultkv.AuthProtectedOAuth ||
		!cfg.Scope.valid() || !validOpenBaoEnrollment(cfg.Scope, cfg.Vault, strings.HasPrefix(cfg.Vault.Namespace, databaseidentity.OpenBaoParentNamespace+"/"), cfg.Enrollment) ||
		strings.Contains(mount+"/", "/data/") || first == "identity" || first == "cubbyhole" ||
		!exactPrefix || relative == "" || !registry.validReference(registry.expectedBinding(Key{Scope: cfg.Scope, RequestID: "record"}).Reference) ||
		!openBaoBindingIssuerName.MatchString(cfg.AuthMount) || cfg.AuthMount == "token" || cfg.RootCAs == nil ||
		cfg.RootCAs.Equal(x509.NewCertPool()) || cfg.ServerSPKISHA256 == ([sha256.Size]byte{}) ||
		cfg.Timeout <= 0 || len(cfg.Enrollments) == 0 {
		return nil, ErrInvalid
	}

	bindingReads := make(map[OpenBaoBindingRead]bool, len(cfg.Enrollments))
	bindingRoles := make(map[string]bool, len(cfg.Enrollments))
	bindingPolicies := make(map[string]bool, len(cfg.Enrollments))
	for _, enrolled := range cfg.Enrollments {
		entry := enrolled.Enrollment
		read := entry.Read
		source, underPrefix := strings.CutPrefix(read.Path, mount+"/subkeys/"+relative+"/")
		if read.Scope != cfg.Scope || read.Vault != cfg.Vault || read.Version != "1" || !underPrefix ||
			!openBaoBindingIssuerSource.MatchString(source) || !openBaoBindingIssuerName.MatchString(entry.Role) ||
			!openBaoBindingIssuerName.MatchString(entry.Policy) || entry.Policy == "default" || entry.Policy == "root" ||
			bindingReads[read] || bindingRoles[entry.Role] || bindingPolicies[entry.Policy] {
			return nil, ErrInvalid
		}
		bindingReads[read], bindingRoles[entry.Role], bindingPolicies[entry.Policy] = true, true, true
	}

	cfg.Timeout = min(cfg.Timeout, vaultkv.MaxOperationTime)
	loginRoles := make(map[string]bool)
	keys := make(map[[sha256.Size]byte]bool)
	entities := make(map[string]bool)
	newLogin := func(profile OpenBaoBindingCertificate) (openBaoBindingCertLogin, error) {
		if loginRoles[profile.Role] || entities[profile.EntityID] || bindingPolicies[profile.Policy] {
			return openBaoBindingCertLogin{}, ErrInvalid
		}
		login, key, err := newOpenBaoBindingCertLogin(cfg, profile)
		if err != nil || keys[key] {
			return openBaoBindingCertLogin{}, ErrInvalid
		}
		loginRoles[profile.Role], keys[key], entities[profile.EntityID], bindingPolicies[profile.Policy] = true, true, true, true
		return login, nil
	}
	mountRead, err := newLogin(cfg.MountRead)
	if err != nil {
		return nil, err
	}
	credential := &OpenBaoBindingCredentials{vault: cfg.Vault, endpoint: origin + "/v1/auth/" + cfg.AuthMount + "/login",
		mountReader: mountRead, bindings: make(map[OpenBaoBindingIssuerEnrollment]openBaoBindingLogins, len(cfg.Enrollments))}
	for _, enrolled := range cfg.Enrollments {
		role, err := newLogin(enrolled.RoleRead)
		if err != nil {
			return nil, err
		}
		policy, err := newLogin(enrolled.PolicyRead)
		if err != nil {
			return nil, err
		}
		issue, err := newLogin(enrolled.Issue)
		if err != nil {
			return nil, err
		}
		credential.bindings[enrolled.Enrollment] = openBaoBindingLogins{role: role, policy: policy, issue: issue}
	}
	return credential, nil
}

func newOpenBaoBindingCertLogin(cfg OpenBaoBindingCredentialsConfig, p OpenBaoBindingCertificate) (openBaoBindingCertLogin, [sha256.Size]byte, error) {
	var none openBaoBindingCertLogin
	var noKey [sha256.Size]byte
	certificate := p.Certificate
	signer, ok := certificate.PrivateKey.(crypto.Signer)
	if !ok || len(certificate.Certificate) == 0 || !openBaoBindingIssuerName.MatchString(p.Role) ||
		!openBaoBindingIssuerName.MatchString(p.Policy) || p.Policy == "root" || p.Policy == "default" ||
		!validOpenBaoCertificateIdentity(p.EntityID, cfg.Enrollment.NamespaceID) {
		return none, noKey, ErrInvalid
	}
	chain := make([][]byte, len(certificate.Certificate))
	for i, raw := range certificate.Certificate {
		chain[i] = bytes.Clone(raw)
	}
	leaf, err := x509.ParseCertificate(chain[0])
	now := time.Now()
	if err != nil || leaf.IsCA || leaf.Subject.CommonName == "" || len(leaf.Subject.CommonName) > 253 ||
		!slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return none, noKey, ErrInvalid
	}
	public, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || !bytes.Equal(public, leaf.RawSubjectPublicKeyInfo) {
		return none, noKey, ErrInvalid
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	client := &http.Client{Timeout: cfg.Timeout, Transport: &http.Transport{
		DialContext: (&net.Dialer{Timeout: cfg.Timeout}).DialContext,
		TLSClientConfig: &tls.Config{
			RootCAs: cfg.RootCAs.Clone(), MinVersion: tls.VersionTLS13,
			Certificates: []tls.Certificate{{Certificate: chain, PrivateKey: signer, Leaf: leaf}},
			VerifyConnection: func(state tls.ConnectionState) error {
				if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
					sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != cfg.ServerSPKISHA256 {
					return ErrUnavailable
				}
				return nil
			},
		},
		TLSHandshakeTimeout: cfg.Timeout, ResponseHeaderTimeout: cfg.Timeout, MaxResponseHeaderBytes: 32 << 10,
		DisableCompression: true, DisableKeepAlives: true, Protocols: protocols,
	}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return openBaoBindingCertLogin{role: p.Role, policy: p.Policy, entity: p.EntityID, commonName: leaf.Subject.CommonName,
		expiresAt: leaf.NotAfter, http: client}, sha256.Sum256(public), nil
}

// Namespaced cert logins return UUID.<native namespace ID>. Pin the
// complete identifier, including the suffix, throughout login and readback.
func validOpenBaoCertificateIdentity(id, namespaceID string) bool {
	if namespaceID == "" {
		return validOpenBaoBindingEntity(id)
	}
	value, ok := strings.CutSuffix(id, "."+namespaceID)
	return ok && validOpenBaoBindingEntity(value)
}

func validOpenBaoBindingEntity(id string) bool {
	return openBaoBindingIssuerResponse.MatchString(id) && id != "00000000-0000-0000-0000-000000000000"
}

// ReadCredential logs in with the dedicated certificate for the requested
// enrollment probe. A mount probe uses its own separate certificate.
func (c *OpenBaoBindingCredentials) ReadCredential(ctx context.Context, entry OpenBaoBindingIssuerEnrollment, path string) (OpenBaoBindingEnrollmentCredential, error) {
	var none OpenBaoBindingEnrollmentCredential
	if c == nil {
		return none, ErrUnavailable
	}
	enrolled, ok := c.bindings[entry]
	if !ok {
		return none, ErrUnavailable
	}
	var login openBaoBindingCertLogin
	switch path {
	case openBaoBindingRoleReadPath + entry.Role:
		login = enrolled.role
	case openBaoBindingPolicyReadPath + entry.Policy:
		login = enrolled.policy
	case openBaoBindingMountReadPath + c.vault.KVMount:
		login = c.mountReader
	default:
		return none, ErrUnavailable
	}
	token, expiry, err := login.login(ctx, c.endpoint, c.vault.Namespace, "1", maxOpenBaoMetadataTokenTTL)
	if err != nil {
		return none, err
	}
	return OpenBaoBindingEnrollmentCredential{Vault: c.vault, Path: path, Token: token, ExpiresAt: expiry}, nil
}

// IssueCredential logs in with the certificate whose policy allows only the
// selected auth/token/create/<role> endpoint. The downstream issuer separately
// verifies a signed enrollment lease before calling this method.
func (c *OpenBaoBindingCredentials) IssueCredential(ctx context.Context, entry OpenBaoBindingIssuerEnrollment) (OpenBaoBindingIssuerCredential, error) {
	var none OpenBaoBindingIssuerCredential
	if c == nil {
		return none, ErrUnavailable
	}
	enrolled, ok := c.bindings[entry]
	if !ok {
		return none, ErrUnavailable
	}
	token, expiry, err := enrolled.issue.login(ctx, c.endpoint, c.vault.Namespace, "0", maxOpenBaoMetadataTokenTTL)
	if err != nil {
		return none, err
	}
	return OpenBaoBindingIssuerCredential{Vault: c.vault, Path: openBaoBindingCreatePath + entry.Role, Token: token, ExpiresAt: expiry}, nil
}

func (profile openBaoBindingCertLogin) login(ctx context.Context, endpoint, namespace string, uses json.Number, maxTTL time.Duration) (string, time.Time, error) {
	started := time.Now().UTC()
	if ctx == nil || ctx.Err() != nil || !started.Before(profile.expiresAt) {
		return "", time.Time{}, ErrUnavailable
	}
	body, err := json.Marshal(struct {
		Name string `json:"name"`
	}{profile.role})
	if err != nil {
		return "", time.Time{}, ErrUnavailable
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", time.Time{}, ErrUnavailable
	}
	request.GetBody = nil
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Cache-Control", "no-store")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Vault-No-Request-Forwarding", "true")
	if namespace != "" {
		request.Header.Set("X-Vault-Namespace", namespace)
	}
	response, err := profile.http.Do(request)
	if err != nil {
		return "", time.Time{}, ErrUnavailable
	}
	defer response.Body.Close()
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusOK || err != nil || mediaType != "application/json" ||
		len(response.Header.Values("Content-Type")) != 1 || len(response.Header.Values("Content-Encoding")) != 0 ||
		response.ContentLength > maxOpenBaoMetadataBody {
		return "", time.Time{}, ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxOpenBaoMetadataBody+1))
	defer clear(raw)
	if err != nil || len(raw) > maxOpenBaoMetadataBody || ctx.Err() != nil {
		return "", time.Time{}, ErrUnavailable
	}
	token, ttl := decodeOpenBaoBindingCertLogin(raw, profile, uses)
	// A local deadline cannot shorten the credential's lifetime on OpenBao.
	if token == "" || ttl <= 0 || ttl > maxTTL {
		return "", time.Time{}, ErrUnavailable
	}
	expiry := started.Add(ttl)
	if profile.expiresAt.Before(expiry) {
		expiry = profile.expiresAt
	}
	// In the D5 flow the caller's context bounds this credential's use.
	// Conservatively account for time already spent before cert login.
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(expiry) {
		expiry = deadline
	}
	if ctx.Err() != nil || !time.Now().Before(expiry) {
		return "", time.Time{}, ErrUnavailable
	}
	return token, expiry.UTC(), nil
}

func decodeOpenBaoBindingCertLogin(raw []byte, profile openBaoBindingCertLogin, uses json.Number) (string, time.Duration) {
	root := openBaoBindingEnrollmentObject(raw)
	id, _ := root["request_id"].(string)
	if !openBaoBindingFields(root, "request_id", "lease_id", "lease_duration", "renewable", "data", "warnings", "wrap_info", "auth", "mount_type") ||
		!validOpenBaoBindingEntity(id) || root["lease_id"] != "" || root["lease_duration"] != json.Number("0") ||
		root["renewable"] != false || root["data"] != nil || root["wrap_info"] != nil || !openBaoBindingEmptyArray(root["warnings"]) ||
		(root["mount_type"] != nil && root["mount_type"] != "cert") {
		return "", 0
	}
	auth, _ := root["auth"].(map[string]any)
	token, _ := auth["client_token"].(string)
	accessor, _ := auth["accessor"].(string)
	seconds, validTTL := openBaoBindingEnrollmentInt(auth["lease_duration"])
	metadata, _ := auth["metadata"].(map[string]any)
	// cert login reports renewability even for a role with a hard maximum TTL.
	// The installed policy grants neither a renewal path nor the default policy.
	_, hasRenewable := auth["renewable"].(bool)
	if !openBaoBindingFields(auth, "client_token", "accessor", "policies", "token_policies", "identity_policies", "metadata",
		"lease_duration", "renewable", "entity_id", "token_type", "orphan", "num_uses", "mfa_requirement") ||
		!validTTL || seconds < 1 || seconds > int64(maxOpenBaoMetadataTokenTTL/time.Second) ||
		len(token) > 16<<10 || !openBaoMetadataToken.MatchString(token) || len(accessor) > 128 ||
		!openBaoMetadataToken.MatchString(accessor) || token == accessor ||
		auth["entity_id"] != profile.entity || auth["token_type"] != "service" || auth["orphan"] != true ||
		!hasRenewable || auth["num_uses"] != uses || auth["mfa_requirement"] != nil ||
		metadata["cert_name"] != profile.role || metadata["common_name"] != profile.commonName ||
		!openBaoBindingExactlyPolicy(auth["policies"], profile.policy) || !openBaoBindingExactlyPolicy(auth["token_policies"], profile.policy) ||
		!openBaoBindingEmptyArray(auth["identity_policies"]) {
		return "", 0
	}
	return token, time.Duration(seconds) * time.Second
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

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
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gowebpki/jcs"
	"golang.org/x/sync/semaphore"
)

const (
	maxOpenBaoMetadataLease = 30 * time.Second
	openBaoRefreshBefore    = 250 * time.Millisecond
	maxOpenBaoLoginResponse = 32 << 10
)

var openBaoCertificateRoleName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,127}$`)

// OpenBaoCertificateAuth pins the native cert mount, active OpenBao peer and
// independent identities for reading the JWT profile and accessing metadata.
// Each role grants only its installed policy and a short-lived service token.
type OpenBaoCertificateAuth struct {
	AuthMount        string
	ServerSPKISHA256 [sha256.Size]byte
	Metadata         OpenBaoCertificateRole
	ProfileRead      OpenBaoCertificateRole
}

type OpenBaoCertificateRole struct {
	Role        string
	Policy      string
	EntityID    string
	Certificate tls.Certificate
}

type vaultMetadataPurpose uint8

const (
	vaultMetadataAccess vaultMetadataPurpose = iota
	vaultProfileRead
)

type openBaoLeases struct {
	lock   *semaphore.Weighted
	leases [2]openBaoMetadataLease
}

type openBaoMetadataCredentials struct {
	*openBaoLeases
	loginURL  string
	namespace string
	logins    [2]openBaoMetadataLogin
}

type openBaoMetadataLogin struct {
	role, policy, entity, commonName string
	certificateExpiresAt             time.Time
	http                             *http.Client
}

type openBaoMetadataLease struct {
	token     string
	expiresAt time.Time
}

func pinOpenBaoServer(tlsConfig *tls.Config, pin [sha256.Size]byte) {
	tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
			sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != pin {
			return errVaultMetadataIO
		}
		return nil
	}
}

func openBaoCredentials(cfg VaultMetadataConfig, trust *tls.Config, timeout time.Duration) (*openBaoMetadataCredentials, error) {
	profile := cfg.CertificateAuth
	if cfg.OpenBao == nil || cfg.Token != "" || cfg.ProfileReadToken != "" ||
		!openBaoCertificateRoleName.MatchString(profile.AuthMount) || profile.AuthMount == "token" ||
		profile.AuthMount == cfg.OpenBao.AuthMount || profile.ServerSPKISHA256 == ([sha256.Size]byte{}) ||
		profile.Metadata.Role == profile.ProfileRead.Role || profile.Metadata.Policy == profile.ProfileRead.Policy ||
		profile.Metadata.EntityID == profile.ProfileRead.EntityID {
		return nil, errVaultMetadataConfig
	}
	for _, entity := range cfg.SubjectEntityIDs {
		if entity == profile.Metadata.EntityID || entity == profile.ProfileRead.EntityID {
			return nil, errVaultMetadataConfig
		}
	}
	metadataCert, err := openBaoLoginCertificate(profile.Metadata)
	if err != nil {
		return nil, err
	}
	profileCert, err := openBaoLoginCertificate(profile.ProfileRead)
	if err != nil || bytes.Equal(metadataCert.Leaf.RawSubjectPublicKeyInfo, profileCert.Leaf.RawSubjectPublicKeyInfo) ||
		metadataCert.Leaf.Subject.CommonName == profileCert.Leaf.Subject.CommonName {
		return nil, errVaultMetadataConfig
	}
	return &openBaoMetadataCredentials{
		openBaoLeases: &openBaoLeases{lock: semaphore.NewWeighted(1)}, namespace: cfg.Endpoint.Namespace,
		loginURL: strings.TrimSuffix(cfg.Endpoint.Origin, "/") + "/v1/auth/" + profile.AuthMount + "/login",
		logins: [2]openBaoMetadataLogin{
			newOpenBaoMetadataLogin(profile.Metadata, metadataCert, trust, timeout),
			newOpenBaoMetadataLogin(profile.ProfileRead, profileCert, trust, timeout),
		},
	}, nil
}

func openBaoLoginCertificate(profile OpenBaoCertificateRole) (tls.Certificate, error) {
	cert := profile.Certificate
	signer, ok := cert.PrivateKey.(crypto.Signer)
	if !ok || len(cert.Certificate) == 0 ||
		!openBaoCertificateRoleName.MatchString(profile.Role) || !openBaoCertificateRoleName.MatchString(profile.Policy) ||
		profile.Policy == "root" || profile.Policy == "default" || strings.HasPrefix(profile.Policy, "iori-prj-v1-") ||
		!openBaoLoginID(profile.EntityID) {
		return tls.Certificate{}, errVaultMetadataConfig
	}
	chain := make([][]byte, len(cert.Certificate))
	for i, der := range cert.Certificate {
		chain[i] = bytes.Clone(der)
	}
	leaf, err := x509.ParseCertificate(chain[0])
	now := time.Now()
	if err != nil || leaf.IsCA || leaf.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0 ||
		strings.TrimSpace(leaf.Subject.CommonName) == "" || len(leaf.Subject.CommonName) > 253 ||
		!slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return tls.Certificate{}, errVaultMetadataConfig
	}
	public, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || !bytes.Equal(public, leaf.RawSubjectPublicKeyInfo) {
		return tls.Certificate{}, errVaultMetadataConfig
	}
	return tls.Certificate{Certificate: chain, PrivateKey: signer, Leaf: leaf}, nil
}

func newOpenBaoMetadataLogin(p OpenBaoCertificateRole, cert tls.Certificate, trust *tls.Config, timeout time.Duration) openBaoMetadataLogin {
	clientTrust := trust.Clone()
	clientTrust.Certificates = []tls.Certificate{cert}
	return openBaoMetadataLogin{
		role: p.Role, policy: p.Policy, entity: p.EntityID, commonName: cert.Leaf.Subject.CommonName,
		certificateExpiresAt: cert.Leaf.NotAfter, http: newVaultMetadataHTTPClient(clientTrust, timeout),
	}
}

func (c *openBaoMetadataCredentials) token(ctx context.Context, purpose vaultMetadataPurpose) (string, error) {
	if err := c.lock.Acquire(ctx, 1); err != nil {
		return "", errVaultMetadataIO
	}
	defer c.lock.Release(1)
	now := time.Now()
	login := &c.logins[purpose]
	if now.Add(openBaoRefreshBefore).Before(c.leases[purpose].expiresAt) {
		return c.leases[purpose].token, nil
	}
	c.leases[purpose] = openBaoMetadataLease{}
	lease, err := login.authenticate(ctx, c.loginURL, c.namespace)
	otherPurpose := vaultProfileRead
	if purpose == vaultProfileRead {
		otherPurpose = vaultMetadataAccess
	}
	other := c.leases[otherPurpose]
	if err != nil || (lease.token == other.token && now.Before(other.expiresAt)) {
		return "", errVaultMetadataIO
	}
	c.leases[purpose] = lease
	return lease.token, nil
}

func (c *openBaoMetadataCredentials) invalidate(ctx context.Context, purpose vaultMetadataPurpose, token string) {
	if c.lock.Acquire(ctx, 1) == nil {
		defer c.lock.Release(1)
		if c.leases[purpose].token == token {
			c.leases[purpose] = openBaoMetadataLease{}
		}
	}
}

func (c *openBaoMetadataCredentials) close() {
	for i := range c.logins {
		c.logins[i].http.CloseIdleConnections()
	}
}

func (l *openBaoMetadataLogin) authenticate(ctx context.Context, loginURL, namespace string) (openBaoMetadataLease, error) {
	started := time.Now()
	if ctx.Err() != nil || !started.Before(l.certificateExpiresAt) {
		return openBaoMetadataLease{}, errVaultMetadataIO
	}
	// The role is validated against the exact lowercase name grammar.
	body := []byte(`{"name":"` + l.role + `"}`)
	raw, err := openBaoLogin(ctx, l.http, loginURL, namespace, body)
	defer clear(raw)
	if err != nil {
		return openBaoMetadataLease{}, err
	}
	token, ttl := l.decodeToken(raw)
	expiresAt := started.Add(ttl)
	if l.certificateExpiresAt.Before(expiresAt) {
		expiresAt = l.certificateExpiresAt
	}
	if token == "" || ctx.Err() != nil || !time.Now().Before(expiresAt) {
		return openBaoMetadataLease{}, errVaultMetadataIO
	}
	return openBaoMetadataLease{token: token, expiresAt: expiresAt}, nil
}

func openBaoLogin(ctx context.Context, client *http.Client, loginURL, namespace string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, loginURL, bytes.NewReader(body))
	if err != nil {
		return nil, errVaultMetadataIO
	}
	req.GetBody = nil
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cache-Control", "no-cache, no-store")
	req.Header.Set("X-Vault-No-Request-Forwarding", "true")
	if namespace != "" {
		req.Header.Set("X-Vault-Namespace", namespace)
	}
	response, err := client.Do(req)
	if err != nil {
		return nil, errVaultMetadataIO
	}
	defer response.Body.Close()
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusOK || err != nil || mediaType != "application/json" ||
		len(response.Header.Values("Content-Type")) != 1 || len(response.Header.Values("Content-Encoding")) != 0 ||
		response.ContentLength > maxOpenBaoLoginResponse {
		return nil, errVaultMetadataIO
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxOpenBaoLoginResponse+1))
	if err != nil || len(raw) > maxOpenBaoLoginResponse || !utf8.Valid(raw) {
		clear(raw)
		return nil, errVaultMetadataIO
	}
	return raw, nil
}

func (l *openBaoMetadataLogin) decodeToken(raw []byte) (string, time.Duration) {
	if _, err := jcs.Transform(raw); err != nil {
		return "", 0
	}
	root, ok := vaultMetadataObject(raw)
	var requestID, mountType string
	if !ok || root["errors"] != nil || json.Unmarshal(root["request_id"], &requestID) != nil || !openBaoLoginID(requestID) ||
		string(root["lease_id"]) != `""` || string(root["lease_duration"]) != "0" || string(root["renewable"]) != "false" ||
		vaultMetadataPresent(root["data"]) || vaultMetadataPresent(root["wrap_info"]) ||
		(vaultMetadataPresent(root["warnings"]) && !vaultMetadataEmptyArray(root["warnings"])) ||
		(vaultMetadataPresent(root["mount_type"]) && (json.Unmarshal(root["mount_type"], &mountType) != nil || (mountType != "" && mountType != "cert"))) {
		return "", 0
	}
	var auth struct {
		Token            string            `json:"client_token"`
		Accessor         string            `json:"accessor"`
		Policies         []string          `json:"policies"`
		TokenPolicies    []string          `json:"token_policies"`
		IdentityPolicies []string          `json:"identity_policies"`
		Metadata         map[string]string `json:"metadata"`
		LeaseDuration    int               `json:"lease_duration"`
		Renewable        *bool             `json:"renewable"`
		EntityID         string            `json:"entity_id"`
		TokenType        string            `json:"token_type"`
		Orphan           bool              `json:"orphan"`
		NumUses          *int              `json:"num_uses"`
		MFA              json.RawMessage   `json:"mfa_requirement"`
	}
	if _, ok := vaultMetadataObject(root["auth"]); !ok || json.Unmarshal(root["auth"], &auth) != nil ||
		!validVaultMetadataToken(auth.Token) || !validVaultMetadataToken(auth.Accessor) || len(auth.Accessor) > 128 ||
		auth.Token == auth.Accessor || auth.LeaseDuration < 1 || auth.LeaseDuration > int(maxOpenBaoMetadataLease/time.Second) ||
		auth.EntityID != l.entity || auth.TokenType != "service" || !auth.Orphan || auth.Renewable == nil ||
		auth.NumUses == nil || *auth.NumUses != 0 || vaultMetadataPresent(auth.MFA) ||
		auth.Metadata["cert_name"] != l.role || auth.Metadata["common_name"] != l.commonName ||
		!slices.Equal(auth.Policies, []string{l.policy}) || !slices.Equal(auth.TokenPolicies, []string{l.policy}) ||
		len(auth.IdentityPolicies) != 0 {
		return "", 0
	}
	return auth.Token, time.Duration(auth.LeaseDuration) * time.Second
}

func openBaoLoginID(id string) bool {
	return vaultMetadataUUID.MatchString(id) && id != "00000000-0000-0000-0000-000000000000"
}

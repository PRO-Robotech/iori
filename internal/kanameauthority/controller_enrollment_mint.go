// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kanameauthority

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/ioricred"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const (
	controllerTokenPath  = "/iam/v1/token"
	controllerMaximumTTL = 15 * time.Minute
)

var (
	errControllerConfiguration = errors.New("invalid Kaname controller credential configuration")
	errControllerExchange      = errors.New("Kaname controller token exchange did not verify")
	controllerServiceAccountID = regexp.MustCompile(`^sva[0-9a-hjkmnp-tv-z]{17}$`)
	controllerAccountID        = regexp.MustCompile(`^acc[0-9a-hjkmnp-tv-z]{17}$`)
	controllerKeyID            = regexp.MustCompile(`^soc[0-9a-hjkmnp-tv-z]{17}$`)
)

// ControllerEnrollmentHTTPSPeer names one exact HTTPS front and pins its leaf
// public key in addition to ordinary hostname and CA verification.
type ControllerEnrollmentHTTPSPeer struct {
	Origin   string
	RootCAs  *x509.CertPool
	LeafSPKI [sha256.Size]byte
}

// ControllerCredentialProfile binds a generated Kaname key to one installed
// service account, private token audience and Iori controller TLS identity.
type ControllerCredentialProfile struct {
	Issuer           string `json:"issuer"`
	Audience         string `json:"audience"`
	ServiceAccountID string `json:"serviceAccountId"`
	AccountID        string `json:"accountId"`
	PeerURI          string `json:"peerUri"`
	ClientID         string `json:"clientId"`
}

func (p ControllerCredentialProfile) SubjectID() string {
	return "service_account:" + p.ServiceAccountID
}

func (p ControllerCredentialProfile) valid() bool {
	issuer, err := ioriclient.NormalizeOrigin(p.Issuer)
	return err == nil && issuer == p.Issuer && validEnrollmentAudience(p.Audience) && p.Audience != p.Issuer &&
		controllerServiceAccountID.MatchString(p.ServiceAccountID) && controllerAccountID.MatchString(p.AccountID) &&
		ownerhttp.ValidPeerURI(p.PeerURI) && controllerKeyID.MatchString(p.ClientID)
}

// ControllerCredentialMinterConfig is the installed workload's renewable
// identity. It contains no enrollment caller credential or management client.
type ControllerCredentialMinterConfig struct {
	Profile      ControllerCredentialProfile
	Issuance     ControllerEnrollmentHTTPSPeer
	TokenKeys    []ioricred.KeyConfig
	ReadTokenKey func(path string, limit int) ([]byte, error)
	PrivateKey   []byte `json:"-"`
	// KeySPKI pins the enrolled key when it is loaded from installation material.
	KeySPKI      [sha256.Size]byte
	KeyExpiresAt time.Time
	MaxTokenTTL  time.Duration
}

func (ControllerCredentialMinterConfig) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "[Kaname controller minter configuration]")
}

// ControllerAccessToken is a fresh bearer verified against the installed
// Kaname signing and controller identity profile.
type ControllerAccessToken struct {
	Bearer    string `json:"-"`
	ExpiresAt time.Time
}

func (ControllerAccessToken) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "[Kaname controller access token]")
}

type ControllerCredentialMinter struct {
	profile   ControllerCredentialProfile
	client    *http.Client
	jwks      *http.Client
	key       *ecdsa.PrivateKey
	federated func(context.Context) ([]byte, error)
	keyExpiry time.Time
	maxTTL    time.Duration
	verify    func(context.Context, string) (ioricred.Verified, error)
}

func (*ControllerCredentialMinter) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "[Kaname controller minter]")
}

func OpenControllerCredentialMinter(cfg ControllerCredentialMinterConfig) (*ControllerCredentialMinter, error) {
	key, err := parseControllerPrivateKey(cfg.PrivateKey)
	if err != nil {
		return nil, err
	}
	if cfg.KeySPKI != ([sha256.Size]byte{}) {
		public, err := x509.MarshalPKIXPublicKey(key.Public())
		if err != nil || sha256.Sum256(public) != cfg.KeySPKI {
			return nil, errControllerConfiguration
		}
	}
	minter, err := newControllerTokenMinter(cfg.Profile, cfg.Issuance, cfg.KeyExpiresAt, cfg.MaxTokenTTL)
	if err != nil {
		return nil, err
	}
	verification := controllerVerificationProfile(cfg.Profile)
	verification.Keys, verification.ReadKeyPEM = cfg.TokenKeys, cfg.ReadTokenKey
	verifier, err := ioricred.New(verification)
	if err != nil {
		minter.Close()
		return nil, errControllerConfiguration
	}
	minter.verify = func(_ context.Context, bearer string) (ioricred.Verified, error) { return verifier.Verify(bearer) }
	minter.key = key
	return minter, nil
}

func newControllerTokenMinter(profile ControllerCredentialProfile, issuance ControllerEnrollmentHTTPSPeer, expiresAt time.Time, maxTTL time.Duration,
) (*ControllerCredentialMinter, error) {
	if !profile.valid() || issuance.Origin != profile.Issuer ||
		maxTTL < time.Second || maxTTL > controllerMaximumTTL || maxTTL%time.Second != 0 ||
		!expiresAt.After(time.Now()) {
		return nil, errControllerConfiguration
	}
	client, err := newControllerHTTPSClient(issuance)
	if err != nil {
		return nil, err
	}
	return &ControllerCredentialMinter{profile: profile, client: client,
		keyExpiry: expiresAt, maxTTL: maxTTL}, nil
}

func controllerVerificationProfile(profile ControllerCredentialProfile) ioricred.Config {
	return ioricred.Config{Issuer: profile.Issuer, Audience: profile.Audience,
		ServiceAccountClients: map[string]string{profile.ClientID: profile.ServiceAccountID}}
}

func (m *ControllerCredentialMinter) Close() {
	m.client.CloseIdleConnections()
	if m.jwks != nil {
		m.jwks.CloseIdleConnections()
	}
}

// Mint presents one fresh assertion to native Kaname for the exact profile
// audience and verifies the signed result before use.
func (m *ControllerCredentialMinter) Mint(ctx context.Context) (ControllerAccessToken, error) {
	started := time.Now().UTC().Truncate(time.Second)
	if !m.keyExpiry.After(started) || ctx.Err() != nil {
		return ControllerAccessToken{}, errControllerExchange
	}
	form, err := m.credentialForm(ctx, started)
	if err != nil {
		return ControllerAccessToken{}, errControllerExchange
	}
	raw, err := controllerJSONRequest(ctx, m.client, http.MethodPost, m.profile.Issuer+controllerTokenPath,
		"application/x-www-form-urlencoded", strings.NewReader(form.Encode()), nil)
	if err != nil {
		return ControllerAccessToken{}, errControllerExchange
	}
	defer clear(raw)
	return m.verifyAccessToken(ctx, raw, started)
}

func (m *ControllerCredentialMinter) credentialForm(ctx context.Context, started time.Time) (url.Values, error) {
	if m.federated != nil {
		assertion, err := m.federated(ctx)
		defer clear(assertion)
		if err != nil || len(assertion) > ioriclient.MaxOriginalBearerBytes || !federatedControllerAssertion.Match(assertion) {
			return nil, errControllerExchange
		}
		return url.Values{"grant_type": {tokenpolicy.GrantTypeJWTBearer}, "assertion": {string(assertion)},
			"audience": {m.profile.Audience}}, nil
	}
	assertion, err := m.clientAssertion(started)
	if err != nil {
		return nil, err
	}
	return url.Values{
		"grant_type": {tokenpolicy.GrantTypeClientCredentials}, "client_assertion_type": {tokenpolicy.ClientAssertionType},
		"client_assertion": {assertion}, "audience": {m.profile.Audience},
	}, nil
}

func (m *ControllerCredentialMinter) clientAssertion(issuedAt time.Time) (string, error) {
	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", errControllerExchange
	}
	encoding := base64.RawURLEncoding
	header, err := json.Marshal(map[string]string{"typ": tokenpolicy.TokenTypeClientAssertion, "alg": tokenpolicy.AlgES256, "kid": m.profile.ClientID})
	if err != nil {
		return "", errControllerExchange
	}
	claims, err := json.Marshal(map[string]any{
		"iss": m.profile.ClientID, "sub": m.profile.ClientID, "aud": []string{m.profile.Issuer},
		"iat": issuedAt.Unix(), "exp": issuedAt.Add(30 * time.Second).Unix(), "jti": encoding.EncodeToString(nonce[:]),
	})
	if err != nil {
		return "", errControllerExchange
	}
	payload := encoding.EncodeToString(header) + "." + encoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(payload))
	r, s, err := ecdsa.Sign(rand.Reader, m.key, digest[:])
	if err != nil {
		return "", errControllerExchange
	}
	var signature [64]byte
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return payload + "." + encoding.EncodeToString(signature[:]), nil
}

func (m *ControllerCredentialMinter) verifyAccessToken(ctx context.Context, raw []byte, started time.Time) (ControllerAccessToken, error) {
	var response struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int64  `json:"expires_in"`
		Scope       string `json:"scope"`
	}
	if !uniqueControllerTokenFields(raw) || json.Unmarshal(raw, &response) != nil || response.TokenType != "Bearer" || response.Scope != "" ||
		response.ExpiresIn <= 0 || response.ExpiresIn > int64(m.maxTTL/time.Second) {
		return ControllerAccessToken{}, errControllerExchange
	}
	verified, err := m.verify(ctx, response.AccessToken)
	if err != nil || verified.Credential.SubjectID != m.profile.SubjectID() || verified.Credential.ClientID != m.profile.ClientID ||
		!verified.ExpiresAt.After(time.Now()) || verified.ExpiresAt.After(m.keyExpiry) {
		return ControllerAccessToken{}, errControllerExchange
	}
	var claims struct {
		Audience  []string `json:"aud"`
		AccountID string   `json:"kaname_account_id"`
		IssuedAt  int64    `json:"iat"`
		ExpiresAt int64    `json:"exp"`
	}
	// The same compact token above has already passed signature and strict JSON verification.
	// Select exact claim names, as the signature verifier does.
	parts := strings.SplitN(response.AccessToken, ".", 3)
	var fields map[string]json.RawMessage
	if !decodeBootstrapPart(parts[1], &fields) ||
		json.Unmarshal(fields["aud"], &claims.Audience) != nil ||
		json.Unmarshal(fields["kaname_account_id"], &claims.AccountID) != nil ||
		json.Unmarshal(fields["iat"], &claims.IssuedAt) != nil || json.Unmarshal(fields["exp"], &claims.ExpiresAt) != nil ||
		!slices.Equal(claims.Audience, []string{m.profile.Audience}) ||
		claims.AccountID != m.profile.AccountID || claims.IssuedAt < started.Add(-30*time.Second).Unix() ||
		claims.IssuedAt > time.Now().Add(30*time.Second).Unix() || claims.ExpiresAt-claims.IssuedAt != response.ExpiresIn {
		return ControllerAccessToken{}, errControllerExchange
	}
	return ControllerAccessToken{Bearer: response.AccessToken, ExpiresAt: verified.ExpiresAt}, nil
}

func uniqueControllerTokenFields(raw []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return false
	}
	fields := map[string]bool{"access_token": true, "token_type": true, "expires_in": true, "scope": true}
	for decoder.More() {
		token, err := decoder.Token()
		field, ok := token.(string)
		if err != nil || !ok || !fields[field] || decoder.Decode(new(json.RawMessage)) != nil {
			return false
		}
		delete(fields, field)
	}
	token, err := decoder.Token()
	return err == nil && token == json.Delim('}') && len(fields) == 0 && decoder.Decode(new(any)) == io.EOF
}

func parseControllerPrivateKey(material []byte) (*ecdsa.PrivateKey, error) {
	if len(material) == 0 || len(material) > 4096 || !bytes.HasPrefix(material, []byte("-----BEGIN PRIVATE KEY-----")) {
		return nil, errControllerConfiguration
	}
	block, rest := pem.Decode(material)
	if block == nil || block.Type != "PRIVATE KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errControllerConfiguration
	}
	defer clear(block.Bytes)
	value, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := value.(*ecdsa.PrivateKey)
	if err != nil || !ok || key.Curve != elliptic.P256() {
		return nil, errControllerConfiguration
	}
	return key, nil
}

func newControllerHTTPSClient(peer ControllerEnrollmentHTTPSPeer) (*http.Client, error) {
	origin, err := ioriclient.NormalizeOrigin(peer.Origin)
	if err != nil || origin != peer.Origin || peer.RootCAs == nil || peer.RootCAs.Equal(x509.NewCertPool()) ||
		peer.LeafSPKI == ([sha256.Size]byte{}) {
		return nil, errControllerConfiguration
	}
	configured, _ := url.Parse(origin) // validated by NormalizeOrigin
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12, ServerName: configured.Hostname(), RootCAs: peer.RootCAs.Clone(),
				VerifyConnection: func(state tls.ConnectionState) error {
					if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
						sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != peer.LeafSPKI {
						return errTLS
					}
					return nil
				},
			},
			// Each exchange verifies the current peer certificate. Credential
			// requests are infrequent and do not need a persistent connection.
			DisableKeepAlives: true,
		},
		Timeout: callTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

func controllerJSONRequest(ctx context.Context, client *http.Client, method, target, contentType string, body io.Reader, bearer []byte) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, errPeer
	}
	// Both a one-shot issuance and a consumed client assertion must stay single on the wire.
	request.GetBody = nil
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Cache-Control", "no-store")
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	if len(bearer) > 0 {
		request.Header.Set("Authorization", "Bearer "+string(bearer))
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, errPeer
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Kaname controller endpoint returned HTTP %d", response.StatusCode)
	}
	mimeType, _, _ := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if mimeType != "application/json" {
		return nil, errPeer
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxReply+1))
	if err != nil || len(raw) > maxReply || ctx.Err() != nil {
		clear(raw)
		return nil, errPeer
	}
	return raw, nil
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/acrlevel"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/ioricred"
)

const (
	kanameAuthorizePath     = "/iam/v1/authorize"
	kanameTokenPath         = "/iam/v1/token"
	kanameIntrospectionPath = "/internal/tokens/introspect"
	kanameLoginPath         = "/login"
	kanameScope             = "openid"
	kanameDefaultTimeout    = 5 * time.Second
	kanameMaxTimeout        = 15 * time.Second

	// KanameOAuthCallbackPath is the exact HTTPS callback registered in Kaname.
	KanameOAuthCallbackPath = loginPath + "/oauth/callback"
	// BrowserOAuthCallbackPath is the HTTPS callback for the Gateway browser client.
	BrowserOAuthCallbackPath = "/console/oauth/callback"
)

var (
	ErrInvalidCredential = errors.New("invalid Kaname OAuth credential")
	ErrKanameUnavailable = errors.New("Kaname OAuth authority unavailable")
	kanameOpaque         = regexp.MustCompile(`^[A-Za-z0-9._~-]+$`)
)

// Identity comes from a signed human access token admitted by Kaname.
type Identity struct {
	SubjectID string
	AccountID string
	ClientID  string
	Audience  string
	ACR       string
	ExpiresAt time.Time
}

// AccessGrant is held by the bridge until the one-time CLI redemption.
type AccessGrant struct {
	AccessToken string
	Identity    Identity
}

type Backend interface {
	BuildAuthorizationURL(state, codeChallenge, acr string) (string, error)
	Exchange(ctx context.Context, code, codeVerifier, acr string) (AccessGrant, error)
	Verify(ctx context.Context, bearer, acr string) (Identity, error)
}

type KanameConfig struct {
	Origin        string
	RedirectURI   string
	ClientID      string
	ClientSecret  string
	TLSConfig     *tls.Config
	ReadTLS       func() (KanameTLSMaterial, error)
	Timeout       time.Duration
	TokenProfile  ioricred.Config
	LiveAdmission access.KanameConfig
	UseIssuerJWKS bool
}

// Kaname uses the public authorization-code lane and the private revocation
// authorities of one installed issuer.
type Kaname struct {
	authorize    url.URL
	tokenURL     string
	redirectURI  string
	clientID     string
	clientSecret string
	issuer       string
	audience     string
	timeout      time.Duration
	verifier     *ioricred.Verifier
	transport    *kanameTransport
	rotation     *kanameRotation
}

type kanameTransport struct {
	http      *http.Client
	jwks      *kanameJWKS
	admission *access.Kaname
}

var _ Backend = (*Kaname)(nil)

func (k *Kaname) cliSessionClient() (issuer, audience, clientID, redirectURI string) {
	return k.issuer, k.audience, k.clientID, k.redirectURI
}

func NewKaname(config KanameConfig) (*Kaname, error) {
	return newKaname(config, KanameOAuthCallbackPath)
}

// NewBrowserKaname creates a Kaname client for the Gateway browser callback.
func NewBrowserKaname(config KanameConfig) (*Kaname, error) {
	return newKaname(config, BrowserOAuthCallbackPath)
}

func newKaname(config KanameConfig, callbackPath string) (*Kaname, error) {
	if config.Timeout == 0 {
		config.Timeout = kanameDefaultTimeout
	}
	origin, err := ioriclient.NormalizeOrigin(config.Origin)
	issuerOrigin, issuerErr := ioriclient.NormalizeOrigin(config.TokenProfile.Issuer)
	if err != nil || issuerErr != nil || origin != issuerOrigin ||
		!validKanameEndpoint(config.RedirectURI, callbackPath) ||
		!validKanameSecret(config.ClientSecret) || config.ClientID == "" ||
		config.ClientID != config.TokenProfile.PortalClientID || len(config.TokenProfile.ServiceAccountClients) != 0 ||
		config.Timeout <= 0 || config.Timeout > kanameMaxTimeout {
		return nil, errors.New("invalid Kaname OAuth client configuration")
	}
	authorize, err := url.Parse(origin + kanameAuthorizePath)
	if err != nil {
		return nil, errors.New("invalid Kaname authorization endpoint")
	}
	live := config.LiveAdmission
	if live.Issuer != config.TokenProfile.Issuer || live.Audience != config.TokenProfile.Audience ||
		live.PortalClientID != config.ClientID || len(live.ServiceAccountClients) != 0 ||
		!validKanameEndpoint(live.IntrospectionURL, kanameIntrospectionPath) ||
		live.Timeout <= 0 || live.Timeout > kanameMaxTimeout {
		return nil, errors.New("invalid Kaname OAuth admission profile")
	}
	k := &Kaname{
		authorize: *authorize, tokenURL: origin + kanameTokenPath, redirectURI: config.RedirectURI,
		clientID: config.ClientID, clientSecret: config.ClientSecret, issuer: config.TokenProfile.Issuer,
		audience: config.TokenProfile.Audience, timeout: config.Timeout,
	}
	if config.UseIssuerJWKS {
		if len(config.TokenProfile.Keys) != 0 {
			return nil, errors.New("invalid Kaname OAuth token profile")
		}
	} else {
		k.verifier, err = ioricred.New(config.TokenProfile)
		if err != nil {
			return nil, errors.New("invalid Kaname OAuth token profile")
		}
	}
	if config.ReadTLS != nil {
		k.rotation = &kanameRotation{config: config, host: authorize.Hostname()}
		_, err = k.rotation.load()
	} else {
		k.transport, err = newKanameTransport(config, authorize.Hostname())
	}
	if err != nil {
		return nil, err
	}
	return k, nil
}

func newKanameTransport(config KanameConfig, host string) (*kanameTransport, error) {
	transport, err := kanameOAuthTransport(config.TLSConfig, host)
	if err != nil {
		return nil, err
	}
	live := config.LiveAdmission
	if live.TLSConfig == nil || live.TLSConfig.RootCAs == nil || live.TLSConfig.ServerName != "" {
		return nil, errors.New("invalid Kaname OAuth admission profile")
	}
	var jwks *kanameJWKS
	if config.UseIssuerJWKS {
		jwks, err = newKanameJWKS(config)
		if err != nil {
			return nil, err
		}
	}
	admission, err := access.NewKaname(live)
	if err != nil {
		return nil, errors.New("could not configure Kaname OAuth admission")
	}
	return &kanameTransport{
		jwks: jwks, admission: admission,
		http: &http.Client{
			Transport:     transport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func (k *Kaname) Close() error {
	if k.rotation != nil {
		return k.rotation.close()
	}
	return k.transport.close()
}

func (c *kanameTransport) close() error {
	c.http.CloseIdleConnections()
	if c.jwks != nil {
		c.jwks.client.CloseIdleConnections()
	}
	return c.admission.Close()
}

func (k *Kaname) BuildAuthorizationURL(state, codeChallenge, acr string) (string, error) {
	if len(state) < 22 || len(state) > 128 || !kanameOpaque.MatchString(state) ||
		!validKanameChallenge(codeChallenge) || !validKanameACR(acr) {
		return "", ErrInvalidCredential
	}
	parameters := url.Values{
		"response_type":         {"code"},
		"client_id":             {k.clientID},
		"redirect_uri":          {k.redirectURI},
		"scope":                 {kanameScope},
		"state":                 {state},
		"code_challenge":        {codeChallenge},
		"code_challenge_method": {"S256"},
	}
	if acr != "" {
		parameters.Set("acr_values", acr)
	}
	target := k.authorize
	target.RawQuery = parameters.Encode()
	return target.String(), nil
}

// BuildLoginURL sends the browser through the console login page before
// returning to the exact authorization request on the same origin.
func (k *Kaname) BuildLoginURL(authorizationURL string) (string, error) {
	authorization, err := url.Parse(authorizationURL)
	if err != nil {
		return "", ErrInvalidCredential
	}
	query, err := url.ParseQuery(authorization.RawQuery)
	if err != nil {
		return "", ErrInvalidCredential
	}
	expected, err := k.BuildAuthorizationURL(query.Get("state"), query.Get("code_challenge"), query.Get("acr_values"))
	if err != nil || authorizationURL != expected {
		return "", ErrInvalidCredential
	}
	login := k.authorize
	login.Path = kanameLoginPath
	login.RawQuery = url.Values{"returnTo": {authorization.RequestURI()}}.Encode()
	return login.String(), nil
}

func (k *Kaname) Exchange(ctx context.Context, code, codeVerifier, acr string) (AccessGrant, error) {
	if len(code) == 0 || len(code) > 1024 || !kanameOpaque.MatchString(code) ||
		len(codeVerifier) < 43 || len(codeVerifier) > 128 || !kanameOpaque.MatchString(codeVerifier) || !validKanameACR(acr) {
		return AccessGrant{}, ErrInvalidCredential
	}
	ctx, cancel := context.WithTimeout(ctx, k.timeout)
	defer cancel()
	transport, generation, err := k.currentTransport()
	if err != nil {
		return AccessGrant{}, err
	}
	ctx, finish := generation.bind(ctx)
	defer finish()
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {k.redirectURI},
		"code_verifier": {codeVerifier},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, k.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return AccessGrant{}, ErrKanameUnavailable
	}
	// The issuer consumes a code on presentation. Disable replay of its request body.
	request.GetBody = nil
	request.SetBasicAuth(url.QueryEscape(k.clientID), url.QueryEscape(k.clientSecret))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Cache-Control", "no-store")
	response, err := transport.http.Do(request)
	if err != nil {
		return AccessGrant{}, ErrKanameUnavailable
	}
	defer response.Body.Close()
	bearer, err := readKanameToken(ctx, response)
	if err != nil {
		return AccessGrant{}, err
	}
	if !k.currentTrust(generation) {
		return AccessGrant{}, ErrKanameUnavailable
	}
	identity, err := k.verify(ctx, transport, generation, bearer, acr)
	if err != nil {
		return AccessGrant{}, err
	}
	return AccessGrant{AccessToken: bearer, Identity: identity}, nil
}

func (k *Kaname) Verify(ctx context.Context, bearer, acr string) (Identity, error) {
	if !validKanameACR(acr) {
		return Identity{}, ErrInvalidCredential
	}
	transport, generation, err := k.currentTransport()
	if err != nil {
		return Identity{}, err
	}
	ctx, finish := generation.bind(ctx)
	defer finish()
	return k.verify(ctx, transport, generation, bearer, acr)
}

func (k *Kaname) verify(ctx context.Context, transport *kanameTransport, generation *kanameGeneration, bearer, acr string) (Identity, error) {
	verifier := k.verifier
	if transport.jwks != nil {
		var err error
		verifier, err = transport.jwks.verifier(ctx)
		if err != nil {
			return Identity{}, err
		}
	}
	if !k.currentTrust(generation) {
		return Identity{}, ErrKanameUnavailable
	}
	verified, err := verifier.Verify(bearer)
	if err != nil || !strings.HasPrefix(verified.Credential.SubjectID, "user:") ||
		verified.Credential.ClientID != k.clientID || !acrlevel.Satisfies(verified.ACR, acr) ||
		!exactKanameAudience(bearer, k.audience) {
		return Identity{}, ErrInvalidCredential
	}
	actor, err := transport.admission.Authenticate(ctx, bearer)
	if !k.currentTrust(generation) {
		return Identity{}, ErrKanameUnavailable
	}
	if errors.Is(err, access.ErrUnauthenticated) {
		return Identity{}, ErrInvalidCredential
	}
	if err != nil || ctx.Err() != nil {
		return Identity{}, ErrKanameUnavailable
	}
	if actor.SubjectID != verified.Credential.SubjectID || actor.ClientID != verified.Credential.ClientID ||
		!actor.ExpiresAt.Equal(verified.ExpiresAt) || actor.Level != acrlevel.Rank(verified.ACR) {
		return Identity{}, ErrInvalidCredential
	}
	return Identity{
		SubjectID: actor.SubjectID, AccountID: actor.AccountID, ClientID: actor.ClientID,
		Audience: k.audience, ACR: verified.ACR, ExpiresAt: verified.ExpiresAt,
	}, nil
}

func validKanameEndpoint(raw, path string) bool {
	origin, ok := strings.CutSuffix(raw, path)
	if !ok {
		return false
	}
	normalized, err := ioriclient.NormalizeOrigin(origin)
	return err == nil && normalized == origin
}

func validKanameSecret(secret string) bool {
	return len(secret) > 0 && len(secret) <= 4096 && strings.IndexFunc(secret, func(value rune) bool {
		return value < '!' || value > '~'
	}) == -1
}

func validKanameChallenge(challenge string) bool {
	if len(challenge) != 43 {
		return false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(challenge)
	return err == nil && len(decoded) == 32
}

func validKanameACR(acr string) bool { return acr == "" || acrlevel.Rank(acr) > 0 }

func kanameOAuthTransport(config *tls.Config, host string) (*http.Transport, error) {
	if config == nil || config.RootCAs == nil || config.InsecureSkipVerify ||
		(config.ServerName != "" && config.ServerName != host) ||
		(config.MaxVersion != 0 && config.MaxVersion < max(config.MinVersion, tls.VersionTLS12)) ||
		len(config.Certificates) != 0 || config.GetClientCertificate != nil {
		return nil, errors.New("invalid Kaname OAuth TLS trust")
	}
	return &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:          config.RootCAs.Clone(),
			ServerName:       host,
			MinVersion:       max(config.MinVersion, tls.VersionTLS12),
			MaxVersion:       config.MaxVersion,
			VerifyConnection: config.VerifyConnection,
		},
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: 16 << 10,
	}, nil
}

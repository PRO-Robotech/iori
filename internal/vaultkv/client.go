// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultkv

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
)

const (
	// MaxOperationTime bounds a single operation including grant and Vault calls.
	MaxOperationTime = 3 * time.Second
	maxRequestBytes  = 4 << 20
	maxResponseBytes = maxRequestBytes + (64 << 10)
	maxLoginBytes    = 16 << 10
	maxErrorBytes    = 8 << 10
	markerValue      = "1"
)

// AuthMode selects the installed Vault credential flow. The zero value uses
// the JWT login flow.
type AuthMode string

const (
	// AuthKanameJWT presents a JWT from the experimental issuer directly to Vault KV.
	AuthKanameJWT AuthMode = "kaname-jwt"
	// AuthProtectedOAuth executes KV operations through the protected OAuth route.
	AuthProtectedOAuth AuthMode = "protected-oauth"
)

// Endpoint names the authoritative Vault HTTPS origin for the installed profile.
// The installation must route the origin to the active node so reads cannot be
// served by a performance standby. Mounts and a nonempty namespace are relative
// Vault paths.
type Endpoint struct {
	Origin    string
	JWTMount  string
	KVMount   string
	Namespace string
	AuthMode  AuthMode
}

type Config struct {
	Endpoint
	RootCAs *x509.CertPool
	Timeout time.Duration
}

type Client struct {
	origin    url.URL
	endpoint  Endpoint
	timeout   time.Duration
	issuer    GrantIssuer
	http      *http.Client
	protected ProtectedExecutor
}

var (
	dnsLabel     = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	mountSegment = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	roleDigest   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	tokenFormat  = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

func New(cfg Config, issuer GrantIssuer) (*Client, error) {
	origin, err := cfg.Endpoint.parse()
	if err != nil {
		return nil, err
	}
	if cfg.AuthMode == AuthProtectedOAuth {
		return nil, errors.New("protected Vault access requires NewProtected")
	}
	if issuer == nil || cfg.Timeout <= 0 {
		return nil, errors.New("Vault requires a request grant issuer and positive timeout")
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.AuthMode == AuthKanameJWT {
		if cfg.RootCAs == nil || cfg.RootCAs.Equal(x509.NewCertPool()) {
			return nil, errors.New("direct Vault access requires explicit HTTPS trust")
		}
		tlsConfig.MinVersion = tls.VersionTLS13
	}
	if cfg.RootCAs != nil {
		tlsConfig.RootCAs = cfg.RootCAs.Clone()
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	timeout := min(cfg.Timeout, MaxOperationTime)
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext:            (&net.Dialer{Timeout: timeout}).DialContext,
			TLSClientConfig:        tlsConfig,
			TLSHandshakeTimeout:    timeout,
			ResponseHeaderTimeout:  timeout,
			MaxResponseHeaderBytes: 64 << 10,
			// Each request uses a new HTTP/1 connection, removing transparent
			// retries on reused connections and TLS/HTTP2 retries of one-use tokens.
			DisableKeepAlives:  true,
			DisableCompression: true,
			Protocols:          protocols,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &Client{
		origin: *origin, endpoint: cfg.Endpoint,
		timeout: timeout, issuer: issuer, http: client,
	}, nil
}

func (e Endpoint) Validate() error {
	_, err := e.parse()
	return err
}

func (e Endpoint) parse() (*url.URL, error) {
	origin, err := url.Parse(e.Origin)
	if err != nil || !validOrigin(origin) || strings.Contains(e.Origin, "#") {
		return nil, errors.New("Vault requires a valid HTTPS origin")
	}
	if e.AuthMode != "" && e.AuthMode != AuthKanameJWT && e.AuthMode != AuthProtectedOAuth {
		return nil, errors.New("invalid Vault authentication mode")
	}
	if (e.AuthMode == "" && !validMount(e.JWTMount)) || (e.AuthMode != "" && e.JWTMount != "") ||
		!validMount(e.KVMount) || e.KVMount == "auth" ||
		strings.HasPrefix(e.KVMount, "auth/") || e.KVMount == "sys" || strings.HasPrefix(e.KVMount, "sys/") ||
		(e.Namespace != "" && !validMount(e.Namespace)) {
		return nil, errors.New("Vault requires valid relative mount and namespace paths")
	}
	return origin, nil
}

func validOrigin(origin *url.URL) bool {
	if origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil ||
		(origin.Path != "" && origin.Path != "/") || origin.RawPath != "" ||
		origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" || origin.Opaque != "" ||
		strings.HasSuffix(origin.Host, ":") {
		return false
	}
	if port := origin.Port(); port != "" {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil || number == 0 {
			return false
		}
	}
	host := origin.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Zone() == "" && (strings.HasPrefix(origin.Host, "[") == ip.Is6())
	}
	if len(host) > 253 || strings.HasPrefix(origin.Host, "[") {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func validMount(value string) bool {
	if len(value) > 255 {
		return false
	}
	for segment := range strings.SplitSeq(value, "/") {
		if !mountSegment.MatchString(segment) || strings.HasSuffix(segment, ".") {
			return false
		}
	}
	return true
}

// Write creates physical version 1 using CAS=0. A retire target accepts only
// the marker and any other target accepts the submitted complete value map.
func (c *Client) Write(ctx context.Context, actor Access, target Target, nonce string, values map[string]string) error {
	marker, err := MarkerName(nonce)
	if err != nil {
		return err
	}
	if (target.RetireOperationID == "") != (len(values) > 0) || len(values) > maxRequestBytes/8 {
		return ErrInvalid
	}
	doc := make(map[string]string, len(values)+1)
	total := len(marker) + len(markerValue)
	for key, value := range values {
		if !vaultinput.ValidKey(key) || !utf8.ValidString(value) {
			return ErrInvalid
		}
		total += len(key) + len(value)
		if total > maxRequestBytes {
			return ErrInvalid
		}
		doc[key] = value
	}
	doc[marker] = markerValue
	body, err := json.Marshal(casBody{Data: doc})
	if err != nil || len(body) > maxRequestBytes {
		return ErrInvalid
	}
	reply, err := c.execute(ctx, actor, target, PurposeWrite, markerDigest(marker), body)
	if err != nil {
		return err
	}
	if !validMetadata(reply["data"]) {
		return ErrUnavailable
	}
	return nil
}

// Confirm verifies the exact marker and keys of an unresolved mutation through
// subkeys. ErrNotFound only describes the observation made by this attempt.
func (c *Client) Confirm(ctx context.Context, actor Access, target Target, nonce string, expectedKeys []string) error {
	marker, err := MarkerName(nonce)
	if err != nil {
		return err
	}
	if (target.RetireOperationID == "") != (len(expectedKeys) > 0) || len(expectedKeys) > maxRequestBytes/8 {
		return ErrInvalid
	}
	expected := make(map[string]struct{}, len(expectedKeys))
	for _, key := range expectedKeys {
		if _, found := expected[key]; found || !vaultinput.ValidKey(key) {
			return ErrInvalid
		}
		expected[key] = struct{}{}
	}
	reply, err := c.execute(ctx, actor, target, PurposeRecover, markerDigest(marker), nil)
	if err != nil {
		return err
	}
	keys, actualMarker, err := readSubkeys(reply)
	if err != nil {
		return err
	}
	if actualMarker != marker || len(keys) != len(expected) {
		return ErrMarkerMismatch
	}
	for key := range expected {
		if _, found := keys[key]; !found {
			return ErrMarkerMismatch
		}
	}
	return nil
}

// HasKey tests a published version's field using only the subkeys route.
func (c *Client) HasKey(ctx context.Context, actor Access, target Target, key string) (bool, error) {
	if !vaultinput.ValidKey(key) {
		return false, ErrInvalid
	}
	reply, err := c.execute(ctx, actor, target, PurposeReference, "", nil)
	if err != nil {
		return false, err
	}
	keys, _, err := readSubkeys(reply)
	if err != nil {
		return false, err
	}
	_, found := keys[key]
	return found, nil
}

// Read returns a published version's values with its reserved marker removed.
func (c *Client) Read(ctx context.Context, actor Access, target Target) (map[string]string, error) {
	reply, err := c.execute(ctx, actor, target, PurposeRead, "", nil)
	if err != nil {
		return nil, err
	}
	return readValues(reply)
}

func (c *Client) execute(ctx context.Context, actor Access, target Target, purpose Purpose, digest string,
	body []byte,
) (jsonObject, error) {
	relativePath, err := c.Path(target)
	if err != nil || !validAccess(actor, target, purpose) {
		return nil, ErrInvalid
	}
	started := time.Now().UTC().Truncate(time.Millisecond)
	deadline := started.Add(c.timeout).Truncate(time.Millisecond)
	if parentDeadline, ok := ctx.Deadline(); ok && parentDeadline.Before(deadline) {
		deadline = parentDeadline.UTC().Truncate(time.Millisecond)
	}
	if !actor.Actor.ExpiresAt.IsZero() && !started.Before(actor.Actor.ExpiresAt) {
		return nil, access.ErrUnauthenticated
	}
	if !actor.Actor.ExpiresAt.IsZero() && actor.Actor.ExpiresAt.Before(deadline) {
		deadline = actor.Actor.ExpiresAt.UTC().Truncate(time.Millisecond)
	}
	operationContext, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	if operationContext.Err() != nil {
		return nil, ErrUnavailable
	}
	attempt, err := uuid.NewRandom()
	if err != nil {
		return nil, ErrUnavailable
	}
	actor.RegistrationSourceVersion = actor.RegistrationSourceVersion.UTC().Truncate(time.Second)
	request := GrantRequest{
		Access: actor, Target: target, Path: relativePath, Endpoint: c.endpoint, AttemptID: attempt.String(),
		StartedAt: started, Deadline: deadline,
		MarkerDigest: digest, Purpose: purpose, Operation: operationForPurpose(purpose),
	}
	route, err := CanonicalRoute(request)
	if err != nil {
		return nil, err
	}
	if c.endpoint.AuthMode == AuthProtectedOAuth {
		return c.executeProtected(operationContext, route, ProtectedOperation{Request: request, Body: body})
	}
	grant, err := c.issuer.Issue(operationContext, request)
	if operationContext.Err() != nil {
		return nil, ErrUnavailable
	}
	if err != nil {
		return nil, operationFailure(err)
	}
	if grant.Request != request || !validGrant(grant) {
		return nil, ErrUnavailable
	}
	if c.endpoint.AuthMode == AuthKanameJWT {
		requestContext, cancelRequest := context.WithDeadline(operationContext, grant.ExpiresAt)
		defer cancelRequest()
		return c.request(requestContext, route, grant.JWT, body, request.Operation)
	}
	loginContext, cancelLogin := context.WithDeadline(operationContext, grant.ExpiresAt)
	token, err := c.login(loginContext, grant)
	cancelLogin()
	if err != nil {
		return nil, err
	}
	return c.request(operationContext, route, token, body, request.Operation)
}

func operationFailure(err error) error {
	switch {
	case errors.Is(err, access.ErrUnauthenticated):
		return access.ErrUnauthenticated
	case errors.Is(err, ErrPermissionDenied):
		return ErrPermissionDenied
	default:
		return ErrUnavailable
	}
}

func validGrant(grant Grant) bool {
	if grant.Mode != grant.Request.Endpoint.AuthMode ||
		!time.Now().Before(grant.ExpiresAt) || grant.ExpiresAt.After(grant.Request.Deadline) ||
		len(grant.JWT) == 0 || len(grant.JWT) > maxLoginBytes || !tokenFormat.MatchString(grant.JWT) {
		return false
	}
	parts := strings.SplitN(grant.JWT, ".", 4)
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return false
	}
	switch grant.Mode {
	case AuthKanameJWT:
		return grant.MaxTokenTTL == 0
	case "":
		digest, found := strings.CutPrefix(grant.Role, "iori-r1-")
		return found && roleDigest.MatchString(digest) && grant.Policy == "iori-p1-"+digest &&
			grant.MaxTokenTTL > 0 && grant.MaxTokenTTL <= MaxTokenTTLSeconds
	default:
		return false
	}
}

func (c *Client) login(ctx context.Context, grant Grant) (string, error) {
	payload := struct {
		Role string `json:"role"`
		JWT  string `json:"jwt"`
	}{Role: grant.Role, JWT: grant.JWT}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", ErrUnavailable
	}
	route := Route{Method: http.MethodPost, Path: "/v1/auth/" + c.endpoint.JWTMount + "/login"}
	reply, err := c.request(ctx, route, "", body, "")
	if err != nil {
		return "", err
	}
	auth, ok := decodeObject(reply["auth"])
	if !ok {
		return "", ErrUnavailable
	}
	var token string
	var leaseSeconds int
	var policies, tokenPolicies, identityPolicies []string
	wantPolicy := []string{grant.Policy}
	if json.Unmarshal(auth["client_token"], &token) != nil ||
		len(token) > maxLoginBytes || !tokenFormat.MatchString(token) ||
		json.Unmarshal(auth["lease_duration"], &leaseSeconds) != nil || leaseSeconds <= 0 || leaseSeconds > grant.MaxTokenTTL ||
		string(auth["token_type"]) != `"service"` ||
		json.Unmarshal(auth["policies"], &policies) != nil || !slices.Equal(policies, wantPolicy) ||
		(auth["token_policies"] != nil &&
			(json.Unmarshal(auth["token_policies"], &tokenPolicies) != nil || !slices.Equal(tokenPolicies, wantPolicy))) ||
		(auth["identity_policies"] != nil &&
			(json.Unmarshal(auth["identity_policies"], &identityPolicies) != nil || len(identityPolicies) != 0)) ||
		(auth["num_uses"] != nil && string(auth["num_uses"]) != "1") {
		return "", ErrUnavailable
	}
	return token, nil
}

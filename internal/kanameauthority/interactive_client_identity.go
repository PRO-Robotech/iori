// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kanameauthority

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/tokenpolicy"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

const (
	bootstrapIdentityPath = "/iam/v1/me"
	// Kaname seeds a single immutable bootstrap service account. The pinned
	// native MintBootstrapToken method can issue only for this principal.
	bootstrapPrincipalID = "svab91854890de887e6d"
	bootstrapMaxLifetime = 15 * time.Minute
	// Cold mints may wait for Kaname's initial signing key to become durable.
	bootstrapMintTimeout     = 20 * time.Second
	bootstrapIdentityTimeout = 20 * time.Second
)

var errBootstrapIdentity = errors.New("Kaname bootstrap service account identity did not verify")

func grpcPayloadLoggingEnabled() bool {
	return os.Getenv("GRPC_BINARY_LOG_FILTER") != "" || grpc.EnableTracing
}

func newBootstrapIdentityClient(config InteractiveClientConfig) (*http.Client, error) {
	issuer, issuerErr := ioriclient.NormalizeOrigin(config.Issuer)
	identityOrigin, ok := strings.CutSuffix(config.IdentityURL, bootstrapIdentityPath)
	canonical, identityErr := ioriclient.NormalizeOrigin(identityOrigin)
	if issuerErr != nil || issuer != config.Issuer || !ok || identityErr != nil || canonical != identityOrigin ||
		!validEnrollmentAudience(config.BootstrapAudience) {
		return nil, errPeer
	}
	issuerURL, _ := url.Parse(issuer)
	identityURL, _ := url.Parse(identityOrigin)
	if issuerURL.Hostname() != identityURL.Hostname() {
		return nil, errPeer
	}
	source := config.IdentityTLS
	if source == nil || source.InsecureSkipVerify || source.RootCAs == nil || source.RootCAs.Equal(x509.NewCertPool()) ||
		len(source.Certificates) != 0 || source.GetClientCertificate != nil || source.ServerName != "" && source.ServerName != identityURL.Hostname() ||
		source.Time != nil || source.KeyLogWriter != nil || source.ClientSessionCache != nil || source.VerifyConnection != nil ||
		source.VerifyPeerCertificate != nil || source.EncryptedClientHelloRejectionVerify != nil {
		return nil, errPeer
	}
	minimumTLS := max(source.MinVersion, tls.VersionTLS12)
	if minimumTLS > tls.VersionTLS13 || source.MaxVersion != 0 && source.MaxVersion < minimumTLS {
		return nil, errPeer
	}
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs: source.RootCAs.Clone(), ServerName: identityURL.Hostname(),
				MinVersion: minimumTLS, MaxVersion: source.MaxVersion,
			},
			ForceAttemptHTTP2: true,
		},
		Timeout: bootstrapIdentityTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

func (c *InteractiveClientProvisioner) bootstrapActor(ctx context.Context) (context.Context, context.CancelFunc, error) {
	if grpcPayloadLoggingEnabled() {
		return nil, nil, errLogging
	}
	mintCtx, cancel := context.WithTimeout(metadata.NewOutgoingContext(ctx, nil), bootstrapMintTimeout)
	issued, err := iamv1.NewInternalBootstrapTokenServiceClient(c.mint).MintBootstrapToken(mintCtx, &iamv1.MintBootstrapTokenRequest{})
	cancel()
	if err != nil {
		return nil, nil, fmt.Errorf("%w (%s)", interactiveFailureMint, status.Code(err))
	}
	if !c.validBootstrapClaims(issued, time.Now()) {
		return nil, nil, errors.Join(errBootstrapIdentity, interactiveFailureBootstrapClaims)
	}
	authenticated, finish := context.WithDeadline(ctx, issued.GetExpiresAt().AsTime())
	if !c.confirmBootstrapIdentity(authenticated, issued.GetAccessToken()) {
		finish()
		return nil, nil, errors.Join(errBootstrapIdentity, interactiveFailureWhoAmI)
	}
	if err := authenticated.Err(); err != nil {
		finish()
		return nil, nil, errors.Join(interactiveFailureWhoAmI, err)
	}
	return bootstrapMetadata(authenticated, issued.GetPrincipalId()), finish, nil
}

// validBootstrapClaims binds the minted envelope to the installation. The
// native WhoAmI request subsequently authenticates the signature and subject.
func (c *InteractiveClientProvisioner) validBootstrapClaims(issued *iamv1.MintBootstrapTokenResponse, now time.Time) bool {
	token := issued.GetAccessToken()
	issue, expiry := issued.GetIssuedAt(), issued.GetExpiresAt()
	if issued.GetTokenType() != "Bearer" || issued.GetPrincipalId() != bootstrapPrincipalID || len(token) > maxGrantJWT || !compactGrant.MatchString(token) ||
		issue.CheckValid() != nil || expiry.CheckValid() != nil || issue.GetNanos() != 0 || expiry.GetNanos() != 0 {
		return false
	}
	iat, exp := issue.GetSeconds(), expiry.GetSeconds()
	if exp <= now.Unix() || iat > now.Add(30*time.Second).Unix() || exp <= iat ||
		exp-iat != issued.GetExpiresIn() || exp-iat > int64(bootstrapMaxLifetime/time.Second) {
		return false
	}
	segments := strings.Split(token, ".")
	var header struct {
		Type      string `json:"typ"`
		Algorithm string `json:"alg"`
	}
	if !decodeBootstrapPart(segments[0], &header) || header.Type != tokenpolicy.TokenTypeAccess || !tokenpolicy.AlgorithmAllowed(header.Algorithm) {
		return false
	}
	var claims struct {
		Issuer        string   `json:"iss"`
		Subject       string   `json:"sub"`
		Audience      []string `json:"aud"`
		IssuedAt      int64    `json:"iat"`
		ExpiresAt     int64    `json:"exp"`
		PrincipalType string   `json:"kaname_principal_type"`
		PrincipalID   string   `json:"kaname_principal_id"`
	}
	return decodeBootstrapPart(segments[1], &claims) && claims.Issuer == c.issuer && claims.Subject == bootstrapPrincipalID &&
		slices.Equal(claims.Audience, []string{c.bootstrapAudience}) && claims.IssuedAt == iat && claims.ExpiresAt == exp &&
		claims.PrincipalType == "service_account" && claims.PrincipalID == bootstrapPrincipalID
}

func decodeBootstrapPart(part string, into any) bool {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(part)
	defer clear(decoded)
	return err == nil && json.Unmarshal(decoded, into) == nil
}

func (c *InteractiveClientProvisioner) confirmBootstrapIdentity(ctx context.Context, token string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.identityURL, nil)
	if err != nil {
		return false
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.identity.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	contentType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if resp.StatusCode != http.StatusOK || contentType != "application/json" {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
	defer clear(raw)
	var me iamv1.WhoAmIResponse
	return err == nil && len(raw) <= maxReply && protojson.Unmarshal(raw, &me) == nil &&
		me.GetSubject() == "service_account:"+bootstrapPrincipalID && me.GetUserId() == "" && me.GetSystemAdmin()
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"time"

	"github.com/PRO-Robotech/iori/internal/nativecreate"
	"github.com/PRO-Robotech/iori/internal/platformsecrets"
)

const (
	portalOAuthTokenFile      = "/var/run/iori/bao-portal-auth/oauth-token"
	portalOAuthRequestTimeout = 5 * time.Second
)

var errPlatformPortalNotFound = errors.New("the OpenBao portal record is absent")

type platformPortalSession struct {
	bao   baoClient
	token string
	until time.Time
}

func openPlatformPortalSession(ctx context.Context, role FoundationRole, tokenFile string) (platformPortalSession, func(), error) {
	jwt, claims, err := readPlatformPodToken(ctx, tokenFile, role.Audience(), kubernetesIssuer,
		os.Getenv("IORI_CONTROLLER_POD_NAME"), os.Getenv("IORI_CONTROLLER_POD_UID"))
	if err != nil {
		return platformPortalSession{}, nil, errors.New("OpenBao portal controller Pod token is unavailable")
	}
	bao, err := openBootstrapListener(platformLoginOrigin, foundationRoleWriterCAFile, "")
	if err != nil {
		return platformPortalSession{}, nil, err
	}
	login, cancel := context.WithDeadline(ctx, time.Unix(claims.expiresAt, 0))
	defer cancel()
	token, until, err := bao.loginKubernetesBatch(login, "auth/"+FoundationAuthMount+"/login", jwt, claims.accountUID,
		role, FoundationTokenTTLSeconds*time.Second)
	if err != nil {
		bao.http.CloseIdleConnections()
		return platformPortalSession{}, nil, err
	}
	if expires := time.Unix(claims.expiresAt, 0); expires.Before(until) {
		until = expires
	}
	return platformPortalSession{bao: bao, token: token, until: until}, bao.http.CloseIdleConnections, nil
}

// OpenGatewayOAuthWriter opens an exact, write-only credential delivery lane.
// The controller reads the claim and version metadata. The API reads the
// actual OAuth credential through its separately authenticated Agent.
func OpenGatewayOAuthWriter(ctx context.Context, purpose platformsecrets.OAuthEnrollmentPurpose) (
	*platformsecrets.OAuthEnrollmentWriter, time.Time, func(), error,
) {
	if !purpose.Valid() {
		return nil, time.Time{}, nil, errors.New("invalid OpenBao OAuth enrollment purpose")
	}
	session, close, err := openPlatformPortalSession(ctx, foundationOAuthPublisher(), portalOAuthTokenFile)
	if err != nil {
		return nil, time.Time{}, nil, err
	}
	writer, err := platformsecrets.OpenOAuthEnrollmentWriter(purpose, func(ctx context.Context, method, path string, body []byte) (map[string]any, error) {
		request, cancel := context.WithTimeout(ctx, portalOAuthRequestTimeout)
		defer cancel()
		data, err := session.call(request, method, path, body)
		if errors.Is(err, errPlatformPortalNotFound) {
			err = platformsecrets.ErrNotFound
		}
		return data, err
	})
	if err != nil {
		close()
		return nil, time.Time{}, nil, err
	}
	return writer, session.until, close, nil
}

func (s platformPortalSession) call(ctx context.Context, method, path string, body []byte) (map[string]any, error) {
	ctx, cancel := context.WithDeadline(ctx, s.until)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, s.bao.origin+"/v1/"+path, bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("could not build the OpenBao portal management request")
	}
	req.GetBody = nil
	req.Header.Set("X-Vault-Token", s.token)
	req.Header.Set("X-Vault-Request", "true")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.bao.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("the OpenBao portal management endpoint is unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent && method == http.MethodPost {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK && (resp.StatusCode != http.StatusNotFound || method != http.MethodGet) {
		return nil, fmt.Errorf("OpenBao portal management HTTP %d", resp.StatusCode)
	}
	if resp.StatusCode == http.StatusNotFound && path == platformHumanRolePath {
		return nil, errPlatformPortalNotFound
	}
	media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || len(resp.Header.Values("Content-Type")) != 1 ||
		len(resp.Header.Values("Content-Encoding")) != 0 {
		return nil, errors.New("invalid OpenBao portal management response media type")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxJSON+1))
	defer clear(raw)
	if err != nil || len(raw) > maxJSON {
		return nil, errors.New("invalid OpenBao portal management response length")
	}
	reply, err := nativecreate.DecodeObject(raw)
	if err != nil {
		return nil, errors.New("malformed OpenBao portal management response")
	}
	if resp.StatusCode == http.StatusNotFound {
		if messages, ok := reply["errors"].([]any); ok && len(messages) == 0 && len(reply) == 1 {
			return nil, errPlatformPortalNotFound
		}
		return nil, errors.New("ambiguous OpenBao portal record absence")
	}
	data, ok := reply["data"].(map[string]any)
	if !ok || reply["errors"] != nil || reply["auth"] != nil || reply["wrap_info"] != nil {
		return nil, errors.New("invalid OpenBao portal management response")
	}
	return data, nil
}

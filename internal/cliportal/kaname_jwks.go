// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"context"
	"crypto/tls"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/ioricred"
)

const (
	kanameJWKSPath         = "/.well-known/kaname/jwks.json"
	kanameJWKSMaxBytes     = 16 << 10
	kanameJWKSRefresh      = 30 * time.Second
	kanameJWKSRetryBackoff = 2 * time.Second
)

type kanameJWKS struct {
	client  *http.Client
	url     string
	profile ioricred.Config
	timeout time.Duration
	mu      sync.Mutex
	current *ioricred.Verifier
	refresh time.Time
}

func newKanameJWKS(config KanameConfig) (*kanameJWKS, error) {
	// The introspection endpoint is already validated as an exact HTTPS URL.
	endpoint := strings.TrimSuffix(config.LiveAdmission.IntrospectionURL, kanameIntrospectionPath) + kanameJWKSPath
	address, err := url.Parse(endpoint)
	if err != nil {
		return nil, err
	}
	inspection := config.LiveAdmission.TLSConfig
	// JWKS is a public read on the internal Kaname listener. Send no client
	// certificate or bearer, and use the same pinned server roots as admission.
	transport, err := kanameOAuthTransport(&tls.Config{
		RootCAs: inspection.RootCAs, MinVersion: inspection.MinVersion, MaxVersion: inspection.MaxVersion,
		InsecureSkipVerify: inspection.InsecureSkipVerify, VerifyConnection: inspection.VerifyConnection,
	}, address.Hostname())
	if err != nil {
		return nil, err
	}
	return &kanameJWKS{
		client: &http.Client{
			Transport:     transport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		url: endpoint, profile: config.TokenProfile, timeout: config.Timeout,
	}, nil
}

func (s *kanameJWKS) verifier(ctx context.Context) (*ioricred.Verifier, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil {
		return nil, ErrKanameUnavailable
	}
	if !time.Now().Before(s.refresh) {
		s.current = s.fetch(ctx)
		if s.current == nil {
			s.refresh = time.Now().Add(kanameJWKSRetryBackoff)
		} else {
			s.refresh = time.Now().Add(kanameJWKSRefresh)
		}
	}
	if s.current == nil {
		return nil, ErrKanameUnavailable
	}
	return s.current, nil
}

func (s *kanameJWKS) fetch(ctx context.Context) *ioricred.Verifier {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
	if err != nil {
		return nil
	}
	request.Header.Set("Accept", "application/jwk-set+json, application/json")
	response, err := s.client.Do(request)
	if err != nil {
		return nil
	}
	defer response.Body.Close()
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || response.StatusCode != http.StatusOK ||
		(mediaType != "application/jwk-set+json" && mediaType != "application/json") || response.ContentLength > kanameJWKSMaxBytes {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, kanameJWKSMaxBytes+1))
	if err != nil || len(raw) > kanameJWKSMaxBytes {
		return nil
	}
	verifier, err := ioricred.NewKanameJWKSVerifier(s.profile, raw)
	if err != nil {
		return nil
	}
	return verifier
}

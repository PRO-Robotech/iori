// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	tokenReviewVersion = "authentication.k8s.io/v1"
	tokenReviewKind    = "TokenReview"
	tokenReviewPath    = "/apis/" + tokenReviewVersion + "/tokenreviews"
	maxReviewTimeout   = 3 * time.Second
	maxReviewBearer    = 16 << 10
	maxReviewResponse  = 64 << 10
	reviewPodNameKey   = "authentication.kubernetes.io/pod-name"
	reviewPodUIDKey    = "authentication.kubernetes.io/pod-uid"
	reviewCredentialID = "authentication.kubernetes.io/credential-id"
)

var (
	ErrTokenReviewDenied      = errors.New("Kubernetes TokenReview denied the bound workload assertion")
	ErrTokenReviewUnavailable = errors.New("Kubernetes TokenReview unavailable")

	reviewBearer = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+=*$`)
	reviewJWT    = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)
	reviewLabel  = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
)

type TokenReviewConfig struct {
	Origin  string
	Issuer  string
	RootCAs *x509.CertPool
	// Credential supplies the API bearer entitled to create TokenReview for this cluster.
	Credential func(context.Context) (string, error)
	Timeout    time.Duration
}

// PodBinding identifies the approved Pod and ServiceAccount in the pinned cluster.
type PodBinding struct {
	Namespace         string
	ServiceAccount    string
	ServiceAccountUID string
	PodName           string
	PodUID            string
}

type ReviewedToken struct {
	JWTID     string
	ExpiresAt time.Time
}

type TokenReviewer struct {
	endpoint   string
	issuer     string
	credential func(context.Context) (string, error)
	timeout    time.Duration
	transport  *http.Transport
	local      *localTokenReviewClient
}

func NewTokenReviewer(config TokenReviewConfig) (*TokenReviewer, error) {
	origin, err := ioriclient.NormalizeOrigin(config.Origin)
	if err != nil || !validReviewIssuer(config.Issuer) || config.RootCAs == nil ||
		config.Credential == nil || config.Timeout <= 0 || config.Timeout > maxReviewTimeout {
		return nil, errors.New("invalid Kubernetes TokenReview configuration")
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	return &TokenReviewer{
		endpoint: origin + tokenReviewPath, issuer: config.Issuer, credential: config.Credential, timeout: config.Timeout,
		transport: &http.Transport{
			DialContext:            (&net.Dialer{Timeout: config.Timeout}).DialContext,
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: config.RootCAs.Clone()},
			TLSHandshakeTimeout:    config.Timeout,
			Protocols:              protocols,
			DisableKeepAlives:      true,
			DisableCompression:     true,
			MaxResponseHeaderBytes: 16 << 10,
		},
	}, nil
}

// Review authenticates the exact assertion through one native TokenReview and checks its Pod binding.
func (r *TokenReviewer) Review(ctx context.Context, assertion []byte, audience string, pod PodBinding) (ReviewedToken, error) {
	if !r.configured() || ctx == nil {
		return ReviewedToken{}, ErrTokenReviewUnavailable
	}
	if !validReviewInput(assertion, audience, pod) {
		return ReviewedToken{}, ErrTokenReviewDenied
	}
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	if ctx.Err() != nil {
		return ReviewedToken{}, ErrTokenReviewUnavailable
	}
	if r.local != nil {
		return r.local.review(ctx, assertion, r.issuer, audience, pod)
	}
	token := string(assertion)
	credential, err := r.credential(ctx)
	if err != nil || ctx.Err() != nil || credential == token ||
		len(credential) > maxReviewBearer || !reviewBearer.MatchString(credential) {
		return ReviewedToken{}, ErrTokenReviewUnavailable
	}
	status, err := r.exchange(ctx, credential, token, audience)
	if err != nil {
		return ReviewedToken{}, err
	}
	if ctx.Err() != nil {
		return ReviewedToken{}, ErrTokenReviewUnavailable
	}
	return status.verify(token, r.issuer, audience, pod, time.Now())
}

func (r *TokenReviewer) configured() bool {
	return r != nil && (r.transport != nil) != (r.local != nil)
}

func validReviewInput(assertion []byte, audience string, pod PodBinding) bool {
	return len(assertion) <= maxReviewBearer && reviewJWT.Match(assertion) && validReviewAudience(audience) && pod.valid()
}

func (r *TokenReviewer) exchange(ctx context.Context, credential, assertion, audience string) (tokenReviewStatus, error) {
	input, err := json.Marshal(tokenReviewRequest{
		Kind: tokenReviewKind, APIVersion: tokenReviewVersion,
		Spec: tokenReviewSpec{Token: assertion, Audiences: []string{audience}},
	})
	if err != nil {
		return tokenReviewStatus{}, ErrTokenReviewUnavailable
	}
	defer clear(input)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.endpoint, bytes.NewReader(input))
	if err != nil {
		return tokenReviewStatus{}, ErrTokenReviewUnavailable
	}
	req.Close = true
	req.GetBody = nil
	req.Header.Set("Authorization", "Bearer "+credential)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := r.transport.RoundTrip(req)
	if err != nil {
		return tokenReviewStatus{}, ErrTokenReviewUnavailable
	}
	defer resp.Body.Close()
	media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || resp.StatusCode != http.StatusCreated || media != "application/json" ||
		len(resp.Header.Values("Content-Type")) != 1 || len(resp.Header.Values("Content-Encoding")) != 0 {
		return tokenReviewStatus{}, ErrTokenReviewUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxReviewResponse+1))
	defer clear(raw)
	var receipt tokenReviewReceipt
	if err != nil || len(raw) > maxReviewResponse || !decodeUniqueReviewJSON(raw, &receipt) ||
		receipt.Kind != tokenReviewKind || receipt.APIVersion != tokenReviewVersion ||
		receipt.Spec.Token != assertion || !soleReviewValue(receipt.Spec.Audiences, audience) {
		return tokenReviewStatus{}, ErrTokenReviewUnavailable
	}
	return receipt.Status, nil
}

func (p PodBinding) valid() bool {
	return reviewLabel.MatchString(p.Namespace) && validReviewDNS(p.ServiceAccount) && validReviewDNS(p.PodName) &&
		jwsv1.ValidID(p.ServiceAccountUID) && jwsv1.ValidID(p.PodUID)
}

func (p PodBinding) username() string {
	return "system:serviceaccount:" + p.Namespace + ":" + p.ServiceAccount
}

func validReviewDNS(value string) bool {
	if len(value) > 253 {
		return false
	}
	for label := range strings.SplitSeq(value, ".") {
		if !reviewLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func validReviewIssuer(value string) bool {
	if !validReviewAudience(value) || strings.ContainsAny(value, "?#\\") {
		return false
	}
	issuer, err := url.Parse(value)
	if err != nil || issuer.Scheme != "https" || issuer.User != nil || issuer.Opaque != "" {
		return false
	}
	_, err = ioriclient.NormalizeOrigin("https://" + issuer.Host)
	return err == nil
}

func validReviewAudience(value string) bool {
	if len(value) == 0 || len(value) > 1024 {
		return false
	}
	for i := range len(value) {
		if value[i] <= ' ' || value[i] >= 0x7f {
			return false
		}
	}
	return true
}

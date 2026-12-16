// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package kubeobserve reads Kubernetes workload facts for external observers.
package kubeobserve

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

const (
	pageSize          = 64
	maxPages          = 16
	maxPods           = 256
	maxPageBytes      = 4 << 20
	maxBatchBytes     = 16 << 20
	maxContinueBytes  = 8 << 10
	maxCredentialSize = 16 << 10
	maxSelectorBytes  = 2048
	maxTimeout        = 30 * time.Second
)

var (
	ErrInvalidConfig   = errors.New("invalid Kubernetes reader configuration")
	ErrUnavailable     = errors.New("Kubernetes observation unavailable")
	ErrExpired         = fmt.Errorf("%w: pagination expired", ErrUnavailable)
	ErrInvalidResponse = fmt.Errorf("%w: invalid Kubernetes response or snapshot continuity", ErrUnavailable)
	ErrLimit           = fmt.Errorf("%w: read budget exceeded", ErrUnavailable)

	dnsLabel  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	dnsName   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)
	labelName = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9_.-]{0,61}[a-zA-Z0-9])?$`)
	bearer    = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+=*$`)
)

// CredentialProvider supplies the installation's read-only Kubernetes bearer
// credential for one observation. Providers must honor context cancellation.
type CredentialProvider func(context.Context) (string, error)

// Config seals one installed Kubernetes API origin and namespaced workload scope.
// MatchLabels is a nonempty conjunction of Kubernetes equality requirements.
type Config struct {
	Origin      string
	RootCAs     *x509.CertPool
	Namespace   string
	MatchLabels map[string]string
	Credentials CredentialProvider
	Timeout     time.Duration
}

type Reader struct {
	endpoint    url.URL
	http        *http.Client
	matchLabels map[string]string
	namespace   string
	selector    string
	credentials CredentialProvider
	timeout     time.Duration
}

func New(cfg Config) (*Reader, error) {
	selector, ok := equalitySelector(cfg.MatchLabels)
	if !ok {
		return nil, ErrInvalidConfig
	}
	endpoint, client, err := newKubernetesClient(cfg)
	if err != nil {
		return nil, err
	}
	endpoint.Path = "/api/v1/namespaces/" + cfg.Namespace + "/pods"
	return &Reader{
		endpoint: endpoint, matchLabels: maps.Clone(cfg.MatchLabels), namespace: cfg.Namespace,
		selector: selector, credentials: cfg.Credentials, timeout: cfg.Timeout, http: client,
	}, nil
}

func newKubernetesClient(cfg Config) (url.URL, *http.Client, error) {
	if !dnsLabel.MatchString(cfg.Namespace) {
		return url.URL{}, nil, ErrInvalidConfig
	}
	return newPinnedKubernetesClient(cfg.Origin, cfg.RootCAs, cfg.Credentials, cfg.Timeout)
}

func newPinnedKubernetesClient(apiOrigin string, roots *x509.CertPool, credentials CredentialProvider, timeout time.Duration) (url.URL, *http.Client, error) {
	origin, err := ioriclient.NormalizeOrigin(apiOrigin)
	if err != nil || roots == nil || roots.Equal(x509.NewCertPool()) ||
		credentials == nil || timeout <= 0 || timeout > maxTimeout {
		return url.URL{}, nil, ErrInvalidConfig
	}
	endpoint, err := url.Parse(origin)
	if err != nil {
		return url.URL{}, nil, ErrInvalidConfig
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	return *endpoint, &http.Client{
		Transport: &http.Transport{
			DialContext: (&net.Dialer{Timeout: timeout}).DialContext,
			TLSClientConfig: &tls.Config{
				RootCAs: roots.Clone(), ServerName: endpoint.Hostname(), MinVersion: tls.VersionTLS12,
			},
			Protocols: protocols, TLSHandshakeTimeout: timeout, DisableCompression: true, MaxConnsPerHost: 8,
			MaxIdleConnsPerHost: 3, IdleConnTimeout: 30 * time.Second, MaxResponseHeaderBytes: 32 << 10,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

func equalitySelector(labels map[string]string) (string, bool) {
	if len(labels) == 0 || len(labels) > maxSelectorBytes/2 {
		return "", false
	}
	terms := make([]string, 0, len(labels))
	for _, key := range slices.Sorted(maps.Keys(labels)) {
		value := labels[key]
		if !validMetadataKey(key) || (value != "" && !labelName.MatchString(value)) {
			return "", false
		}
		terms = append(terms, key+"="+value)
	}
	selector := strings.Join(terms, ",")
	return selector, len(selector) <= maxSelectorBytes
}

func validMetadataKey(key string) bool {
	prefix, name, qualified := strings.Cut(key, "/")
	if !qualified {
		return labelName.MatchString(key)
	}
	return dnsSubdomain(prefix) && labelName.MatchString(name)
}

func dnsSubdomain(name string) bool {
	return len(name) <= 253 && dnsName.MatchString(name)
}

// Matches checks the installed namespace and exact matchLabels selector.
func (r *Reader) Matches(namespace string, labels map[string]string) bool {
	return r != nil && r.namespace == namespace && maps.Equal(r.matchLabels, labels)
}

// List starts a Most Recent Kubernetes LIST and returns a complete snapshot at
// its collection ResourceVersion. A failed page invalidates the entire read.
func (r *Reader) List(ctx context.Context) (Snapshot, error) {
	if r == nil || r.http == nil {
		return Snapshot{}, ErrInvalidConfig
	}
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	credential, err := readCredential(ctx, r.credentials)
	if err != nil {
		return Snapshot{}, err
	}
	return r.list(ctx, credential, "")
}

func (r *Reader) list(ctx context.Context, credential string, exact ResourceVersion) (Snapshot, error) {
	return r.listMatching(ctx, credential, exact, nil)
}

func (r *Reader) listMatching(ctx context.Context, credential string, exact ResourceVersion, retain func(podJSON) bool) (Snapshot, error) {
	result := Snapshot{ResourceVersion: exact, Pods: []Pod{}}
	seenUIDs := make(map[UID]struct{})
	seenNames := make(map[string]struct{})
	seenTokens := make(map[string]struct{})
	var token string
	remainingBytes := maxBatchBytes
	for range maxPages {
		if remainingBytes == 0 {
			return Snapshot{}, ErrLimit
		}
		page, size, err := r.readPage(ctx, credential, token, exact, min(maxPageBytes, remainingBytes))
		if err != nil {
			return Snapshot{}, err
		}
		remainingBytes -= size
		if result.ResourceVersion == "" {
			result.ResourceVersion = page.ResourceVersion
		}
		if result.ResourceVersion != page.ResourceVersion {
			return Snapshot{}, ErrInvalidResponse
		}
		if len(seenUIDs)+len(page.Items) > maxPods {
			return Snapshot{}, ErrLimit
		}
		for _, item := range page.Items {
			_, seenUID := seenUIDs[item.UID]
			_, seenName := seenNames[item.Name]
			if seenUID || seenName || !r.inScope(item) {
				return Snapshot{}, ErrInvalidResponse
			}
			seenUIDs[item.UID] = struct{}{}
			seenNames[item.Name] = struct{}{}
			if retain == nil || retain(item) {
				result.Pods = append(result.Pods, item.Pod)
			}
		}
		if ctx.Err() != nil {
			return Snapshot{}, unavailable(ctx)
		}
		token = page.Continue
		if token == "" {
			return result, nil
		}
		if _, duplicate := seenTokens[token]; duplicate {
			return Snapshot{}, ErrInvalidResponse
		}
		seenTokens[token] = struct{}{}
	}
	return Snapshot{}, ErrLimit
}

func (r *Reader) inScope(item podJSON) bool {
	return item.Namespace == r.namespace && matchesLabels(item.labels, r.matchLabels)
}

func matchesLabels(labels, wanted map[string]string) bool {
	for key, want := range wanted {
		if value, exists := labels[key]; !exists || value != want {
			return false
		}
	}
	return true
}

func (r *Reader) readPage(ctx context.Context, credential, token string, exact ResourceVersion, maxBytes int) (podListJSON, int, error) {
	query := url.Values{"limit": {strconv.Itoa(pageSize)}}
	if r.selector != "" {
		query.Set("labelSelector", r.selector)
	}
	if token != "" {
		query.Set("continue", token)
	} else if exact != "" {
		query.Set("resourceVersion", string(exact))
		query.Set("resourceVersionMatch", "Exact")
	}
	endpoint := r.endpoint
	endpoint.RawQuery = query.Encode()
	// Without an exact revision the initial request is Most Recent.
	// Continuation tokens carry the established revision in either mode.
	raw, status, err := readKubernetesJSON(ctx, r.http, endpoint, credential, maxBytes)
	if status == http.StatusGone {
		return podListJSON{}, 0, ErrExpired
	}
	if err != nil {
		return podListJSON{}, 0, err
	}
	page, err := decodePodList(raw)
	return page, len(raw), err
}

func readCredential(ctx context.Context, provider CredentialProvider) (string, error) {
	if ctx.Err() != nil {
		return "", unavailable(ctx)
	}
	credential, err := provider(ctx)
	if err != nil || ctx.Err() != nil || len(credential) > maxCredentialSize || !bearer.MatchString(credential) {
		return "", unavailable(ctx)
	}
	return credential, nil
}

func readKubernetesJSON(ctx context.Context, client *http.Client, endpoint url.URL, credential string, maxBytes int) ([]byte, int, error) {
	return readKubernetesJSONResponse(ctx, client, endpoint, credential, maxBytes, false)
}

func readKubernetesJSONResponse(ctx context.Context, client *http.Client, endpoint url.URL, credential string, maxBytes int, readNotFound bool) ([]byte, int, error) {
	req, err := kubernetesJSONRequest(ctx, endpoint, credential)
	if err != nil {
		return nil, 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, unavailable(ctx)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && !(readNotFound && resp.StatusCode == http.StatusNotFound) {
		return nil, resp.StatusCode, ErrUnavailable
	}
	if !kubernetesJSONContent(resp) {
		return nil, resp.StatusCode, ErrInvalidResponse
	}
	if resp.ContentLength > int64(maxBytes) {
		return nil, resp.StatusCode, ErrLimit
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxBytes)+1))
	if err != nil || ctx.Err() != nil {
		return nil, resp.StatusCode, unavailable(ctx)
	}
	if len(raw) > maxBytes {
		return nil, resp.StatusCode, ErrLimit
	}
	return raw, resp.StatusCode, nil
}

func kubernetesJSONRequest(ctx context.Context, endpoint url.URL, credential string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, ErrInvalidConfig
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+credential)
	req.Header.Set("Cache-Control", "no-cache, no-store")
	return req, nil
}

func kubernetesJSONContent(resp *http.Response) bool {
	mediaType, parameters, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	charset, hasCharset := parameters["charset"]
	return err == nil && mediaType == "application/json" && (!hasCharset || strings.EqualFold(charset, "utf-8")) &&
		len(resp.Header.Values("Content-Type")) == 1 && len(resp.Header.Values("Content-Encoding")) == 0
}

func unavailable(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return ErrUnavailable
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const (
	maxOpenBaoMetadataBody     = 64 << 10
	maxOpenBaoMetadataTokenTTL = 30 * time.Second
)

var openBaoMetadataToken = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// OpenBaoBindingRead identifies one authorized GET of one native KV v2
// subkeys path and version. Path is the literal OpenBao ACL path, without /v1/.
type OpenBaoBindingRead struct {
	Scope   Scope
	Vault   vaultkv.Endpoint
	Path    string
	Version string
}

// OpenBaoBindingCredential is a short-lived, owner-only native token for the
// issued read. Its policy permits only read on that exact subkeys path. The
// issuer owns enrollment, token scope, and expiry. The reader pins the query
// version because the path policy does not authorize individual KV versions.
type OpenBaoBindingCredential struct {
	Read      OpenBaoBindingRead
	Token     string
	ExpiresAt time.Time
	// Enrollment is the live, fenced incarnation confirmed for Read by the issuer.
	Enrollment databaseidentity.OpenBaoEnrollment
}

type IssueOpenBaoBindingCredential func(context.Context, OpenBaoBindingRead) (OpenBaoBindingCredential, error)

// OpenBaoDatabaseBindingConfig uses the same Environment and physical data
// prefix as the registry. Vault.Origin must reach the active OpenBao node.
type OpenBaoDatabaseBindingConfig struct {
	Scope             Scope
	Vault             vaultkv.Endpoint
	VaultPathPrefix   string
	EnvironmentScoped bool
	RootCAs           *x509.CertPool
	Timeout           time.Duration
	Issue             IssueOpenBaoBindingCredential
}

// NewOpenBaoDatabaseBindingObserver constructs a metadata-only reader using
// explicit OpenBao trust and per-read credential issuance.
func NewOpenBaoDatabaseBindingObserver(cfg OpenBaoDatabaseBindingConfig) (ObserveDatabaseBinding, error) {
	origin, err := ioriclient.NormalizeOrigin(cfg.Vault.Origin)
	mount, _, _ := strings.Cut(cfg.Vault.KVMount+"/data/", "/data/")
	first, _, _ := strings.Cut(mount, "/")
	dataPrefix := mount + "/data/"
	binding := Config{Scope: cfg.Scope, Vault: cfg.Vault, VaultPathPrefix: cfg.VaultPathPrefix, EnvironmentScoped: cfg.EnvironmentScoped}
	if err != nil || origin != cfg.Vault.Origin || cfg.Vault.Validate() != nil || cfg.Vault.AuthMode != vaultkv.AuthProtectedOAuth ||
		!cfg.Scope.valid() || mount != cfg.Vault.KVMount || first == "identity" || first == "cubbyhole" ||
		(cfg.EnvironmentScoped && cfg.Vault.Namespace != cfg.Scope.openBaoNamespace()) ||
		!strings.HasPrefix(cfg.VaultPathPrefix, dataPrefix) || len(cfg.VaultPathPrefix) <= len(dataPrefix) ||
		!binding.validReference(binding.expectedBinding(Key{Scope: cfg.Scope, RequestID: "record"}).Reference) ||
		cfg.RootCAs == nil || cfg.RootCAs.Equal(x509.NewCertPool()) || cfg.Timeout <= 0 || cfg.Issue == nil {
		return nil, ErrInvalid
	}
	originURL, err := url.Parse(origin)
	if err != nil {
		return nil, ErrInvalid
	}
	timeout := min(cfg.Timeout, vaultkv.MaxOperationTime)
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	reader := openBaoBindingObserver{
		binding: binding,
		origin:  *originURL,
		issue:   cfg.Issue,
		timeout: timeout,
		http: &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				DialContext:            (&net.Dialer{Timeout: timeout}).DialContext,
				TLSClientConfig:        &tls.Config{RootCAs: cfg.RootCAs.Clone(), MinVersion: tls.VersionTLS13},
				TLSHandshakeTimeout:    timeout,
				ResponseHeaderTimeout:  timeout,
				MaxResponseHeaderBytes: 32 << 10,
				DisableCompression:     true,
				DisableKeepAlives:      true,
				Protocols:              protocols,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	return reader.observe, nil
}

type openBaoBindingObserver struct {
	binding Config
	origin  url.URL
	issue   IssueOpenBaoBindingCredential
	timeout time.Duration
	http    *http.Client
}

func (o *openBaoBindingObserver) observe(ctx context.Context, publication Publication) (DatabaseBindingObservation, error) {
	var result DatabaseBindingObservation
	if ctx == nil || ctx.Err() != nil || publication.Key.Scope != o.binding.Scope || publication.Vault != o.binding.Vault ||
		!validOpenBaoEnrollment(publication.Key.Scope, publication.Vault, o.binding.EnvironmentScoped, publication.Enrollment) ||
		!requestIDPattern.MatchString(publication.Key.RequestID) || publication.Binding != o.binding.expectedBinding(publication.Key) {
		return result, ErrUnavailable
	}

	started := time.Now().UTC()
	ctx, cancel := context.WithDeadline(ctx, started.Add(o.timeout))
	defer cancel()
	mount := o.binding.Vault.KVMount
	ref := publication.Binding.Reference
	read := OpenBaoBindingRead{Scope: o.binding.Scope, Vault: o.binding.Vault,
		Path: mount + "/subkeys/" + strings.TrimPrefix(ref.Path, mount+"/data/"), Version: ref.Version}
	credential, err := o.issue(ctx, read)
	issued := time.Now().UTC()
	if err != nil || ctx.Err() != nil || credential.Read != read || credential.Enrollment != publication.Enrollment ||
		!issued.Before(credential.ExpiresAt) ||
		credential.ExpiresAt.After(started.Add(maxOpenBaoMetadataTokenTTL)) || len(credential.Token) > 16<<10 ||
		!openBaoMetadataToken.MatchString(credential.Token) {
		return result, ErrUnavailable
	}
	expiresAt := started.Add(vaultkv.MaxOperationTime)
	if credential.ExpiresAt.Before(expiresAt) {
		expiresAt = credential.ExpiresAt.UTC()
	}
	ctx, cancelRead := context.WithDeadline(ctx, expiresAt)
	defer cancelRead()

	endpoint := o.origin
	endpoint.Path = "/v1/" + read.Path
	endpoint.RawQuery = url.Values{"version": []string{read.Version}}.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return result, ErrUnavailable
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Cache-Control", "no-store")
	request.Header.Set("X-Vault-No-Request-Forwarding", "true")
	request.Header.Set("X-Vault-Token", credential.Token)
	if ns := o.binding.Vault.Namespace; ns != "" {
		request.Header.Set("X-Vault-Namespace", ns)
	}
	response, err := o.http.Do(request)
	if err != nil {
		return result, ErrUnavailable
	}
	defer response.Body.Close()
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || response.Header.Get("Content-Encoding") != "" ||
		response.ContentLength > maxOpenBaoMetadataBody ||
		(response.StatusCode != http.StatusOK && response.StatusCode != http.StatusNotFound) {
		return result, ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxOpenBaoMetadataBody+1))
	defer clear(raw)
	if err != nil || len(raw) > maxOpenBaoMetadataBody {
		return result, ErrUnavailable
	}
	measuredAt := time.Now().UTC()
	keys := publication.Keys()
	fields, deletionTime, err := vaultkv.DecodeOpenBaoVersionSubkeys(raw, response.StatusCode, read.Version, keys[:], measuredAt)
	if err != nil || ctx.Err() != nil {
		return result, ErrUnavailable
	}
	if !deletionTime.IsZero() && deletionTime.Before(expiresAt) {
		expiresAt = deletionTime.UTC()
	}
	if !time.Now().Before(expiresAt) {
		return result, ErrUnavailable
	}
	return DatabaseBindingObservation{Vault: publication.Vault, Reference: ref, Enrollment: credential.Enrollment, Fields: fields,
		MeasuredAt: measuredAt, ExpiresAt: expiresAt}, nil
}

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
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	openBaoDatabaseDataVersion     = "1"
	maxOpenBaoDatabaseDataBody     = 136 << 10
	maxOpenBaoDatabaseDataToken    = 16 << 10
	maxOpenBaoDatabaseDataTokenTTL = 30 * time.Second
)

// OpenBaoDatabaseDataRead binds one selector from the signed launch plan to a
// fresh decision obtained from the authenticated database metadata owner. The
// Guard must pass the same scope, subject, and selector it used for the owner
// query and the corresponding digest from the plan. It keeps its own grant
// and enrollment checks in force during the read.
type OpenBaoDatabaseDataRead struct {
	Scope                      workloaddelivery.Scope
	ServiceAccountID, ClientID string
	Selector                   referencemeta.DatabaseWorkloadSelector
	BindingDigest              string
	Binding                    referencemeta.DatabaseWorkloadBinding
	EvidenceExpiresAt          time.Time
}

// OpenBaoDatabaseDataAccess asks the installed broker for one credential for
// this specific attempt. Path is the literal KV v2 data ACL path before /v1/.
// The Guard enforces Version on the HTTP request because the ACL is path-based.
type OpenBaoDatabaseDataAccess struct {
	AttemptID                  string
	Scope                      workloaddelivery.Scope
	ServiceAccountID, ClientID string
	Selector                   referencemeta.DatabaseWorkloadSelector
	BindingDigest              string
	Vault                      vaultkv.Endpoint
	Path, Version              string
	Enrollment                 databaseidentity.OpenBaoEnrollment
	EvidenceExpiresAt          time.Time
}

// OpenBaoDatabaseDataCredential carries a one-use token and the independently
// confirmed native incarnation of the child namespace and KV mount. The
// broker's fence must keep that confirmation valid through EnrollmentExpiresAt.
type OpenBaoDatabaseDataCredential struct {
	Access              OpenBaoDatabaseDataAccess
	Enrollment          databaseidentity.OpenBaoEnrollment
	EnrollmentExpiresAt time.Time
	Token               string `json:"-"`
	ExpiresAt           time.Time
}

func (OpenBaoDatabaseDataCredential) String() string {
	return "[OpenBao database data credential redacted]"
}
func (c OpenBaoDatabaseDataCredential) GoString() string {
	return c.String()
}

// IssueOpenBaoDatabaseDataCredential independently verifies the active data
// reader role, exact read-only ACL, and enrollment. It issues a fresh token
// with one use, no inherited privileges, and only this exact data path. The
// metadata reader uses a separate role and policy for the subkeys route.
type IssueOpenBaoDatabaseDataCredential func(context.Context, OpenBaoDatabaseDataAccess) (OpenBaoDatabaseDataCredential, error)

// OpenBaoDatabaseDataReaderConfig pins the active OpenBao origin and trust for
// the installation. Vault.Namespace is the logical workload namespace for
// ordinary Secret and Config. Vault.KVMount is the single child database mount.
type OpenBaoDatabaseDataReaderConfig struct {
	InstallationID string
	Vault          vaultkv.Endpoint
	RootCAs        *x509.CertPool
	Timeout        time.Duration
	Issue          IssueOpenBaoDatabaseDataCredential
}

type OpenBaoDatabaseDataReader struct {
	installation string
	vault        vaultkv.Endpoint
	origin       url.URL
	timeout      time.Duration
	issue        IssueOpenBaoDatabaseDataCredential
	http         *http.Client
}

func NewOpenBaoDatabaseDataReader(cfg OpenBaoDatabaseDataReaderConfig) (*OpenBaoDatabaseDataReader, error) {
	origin, err := ioriclient.NormalizeOrigin(cfg.Vault.Origin)
	parsed, parseErr := url.Parse(origin)
	mount := cfg.Vault.KVMount
	literal, _, _ := strings.Cut(mount+"/data/", "/data/")
	first, _, _ := strings.Cut(mount, "/")
	ns := cfg.Vault.Namespace
	if err != nil || parseErr != nil || origin != cfg.Vault.Origin || cfg.Vault.Validate() != nil ||
		cfg.Vault.AuthMode != vaultkv.AuthProtectedOAuth || literal != mount || first == "identity" || first == "cubbyhole" ||
		ns == databaseidentity.OpenBaoParentNamespace || strings.HasPrefix(ns, databaseidentity.OpenBaoParentNamespace+"/") ||
		!jwsv1.ValidID(cfg.InstallationID) || cfg.RootCAs == nil || cfg.RootCAs.Equal(x509.NewCertPool()) ||
		cfg.Timeout <= 0 || cfg.Issue == nil {
		return nil, ErrInvalid
	}
	timeout := min(cfg.Timeout, vaultkv.MaxOperationTime)
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	return &OpenBaoDatabaseDataReader{
		installation: cfg.InstallationID, vault: cfg.Vault, origin: *parsed, timeout: timeout, issue: cfg.Issue,
		http: &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				DialContext:            (&net.Dialer{Timeout: timeout}).DialContext,
				TLSClientConfig:        &tls.Config{RootCAs: cfg.RootCAs.Clone(), MinVersion: tls.VersionTLS13},
				TLSHandshakeTimeout:    timeout,
				ResponseHeaderTimeout:  timeout,
				MaxResponseHeaderBytes: 32 << 10,
				DisableCompression:     true,
				// A fresh HTTP/1 connection avoids transport retries of a one-use token.
				DisableKeepAlives: true,
				Protocols:         protocols,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// Read returns the selected ca or dsn from the exact initial version. Every
// unverified or unavailable result is empty and carries a redacted error.
func (r *OpenBaoDatabaseDataReader) Read(ctx context.Context, read OpenBaoDatabaseDataRead) (string, error) {
	started := time.Now()
	if r == nil || r.issue == nil || ctx == nil || ctx.Err() != nil || !started.Before(read.EvidenceExpiresAt) || !r.accepts(read) {
		return "", vaultkv.ErrUnavailable
	}
	ctx, cancel := context.WithDeadline(ctx, earlierOpenBaoDatabaseDataDeadline(started.Add(r.timeout), read.EvidenceExpiresAt))
	defer cancel()
	attempt, err := uuid.NewRandom()
	if err != nil || ctx.Err() != nil {
		return "", vaultkv.ErrUnavailable
	}
	scope := read.Scope
	vault := r.vault
	vault.Namespace = databaseidentity.OpenBaoNamespace(scope.InstallationID, scope.AccountID, scope.ProjectID, scope.ApplicationID, scope.EnvironmentID)
	access := OpenBaoDatabaseDataAccess{AttemptID: attempt.String(), Scope: scope, ServiceAccountID: read.ServiceAccountID, ClientID: read.ClientID,
		Selector: read.Selector, BindingDigest: read.BindingDigest, Vault: vault, Path: read.Binding.Reference.Path,
		Version: openBaoDatabaseDataVersion, Enrollment: read.Binding.Enrollment, EvidenceExpiresAt: read.EvidenceExpiresAt}
	requested := time.Now()
	credential, err := r.issue(ctx, access)
	now := time.Now()
	if err != nil || ctx.Err() != nil || credential.Access != access || credential.Enrollment != access.Enrollment ||
		!now.Before(read.EvidenceExpiresAt) || !now.Before(credential.EnrollmentExpiresAt) || !now.Before(credential.ExpiresAt) ||
		credential.ExpiresAt.After(requested.Add(maxOpenBaoDatabaseDataTokenTTL)) ||
		len(credential.Token) > maxOpenBaoDatabaseDataToken || !openBaoMetadataToken.MatchString(credential.Token) {
		return "", vaultkv.ErrUnavailable
	}
	leaseDeadline := earlierOpenBaoDatabaseDataDeadline(credential.ExpiresAt, credential.EnrollmentExpiresAt)
	ctx, cancelRead := context.WithDeadline(ctx, leaseDeadline)
	defer cancelRead()
	return r.get(ctx, access, credential.Token)
}

func (r *OpenBaoDatabaseDataReader) accepts(read OpenBaoDatabaseDataRead) bool {
	binding := read.Binding
	keys := (Publication{}).Keys()
	if read.Scope.InstallationID != r.installation || !read.Scope.Valid() ||
		!ids.IsValid(read.ServiceAccountID, "sva") || !ids.IsValid(read.ClientID, "soc") ||
		binding.Selector != read.Selector || !slices.Contains(keys[:], read.Selector.Key) ||
		!databaseidentity.ValidSourceID(read.Selector.SourceID) || !strings.HasSuffix(binding.Reference.Path, "/"+read.Selector.SourceID) ||
		binding.Reference.Version != openBaoDatabaseDataVersion || len(binding.Vault.Origin)+len(binding.Vault.Namespace)+len(binding.Reference.Path) > maxVaultCoordinateBytes ||
		!binding.ValidForScope(r.vault, []string{r.vault.KVMount}, read.Scope) {
		return false
	}
	digest, err := binding.BindingDigest()
	return err == nil && digest == read.BindingDigest
}

func (r *OpenBaoDatabaseDataReader) get(ctx context.Context, access OpenBaoDatabaseDataAccess, token string) (string, error) {
	endpoint := r.origin
	endpoint.Path = "/v1/" + access.Path
	endpoint.RawQuery = "version=" + openBaoDatabaseDataVersion
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil || ctx.Err() != nil {
		return "", vaultkv.ErrUnavailable
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Cache-Control", "no-store")
	request.Header.Set("X-Vault-No-Request-Forwarding", "true")
	request.Header.Set("X-Vault-Namespace", access.Vault.Namespace)
	request.Header.Set("X-Vault-Token", token)
	response, err := r.http.Do(request)
	if err != nil {
		return "", vaultkv.ErrUnavailable
	}
	defer response.Body.Close()
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusOK || err != nil || mediaType != "application/json" ||
		len(response.Header.Values("Content-Type")) != 1 || len(response.Header.Values("Content-Encoding")) != 0 ||
		response.ContentLength > maxOpenBaoDatabaseDataBody {
		return "", vaultkv.ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxOpenBaoDatabaseDataBody+1))
	defer clear(raw)
	if err != nil || len(raw) > maxOpenBaoDatabaseDataBody || ctx.Err() != nil {
		return "", vaultkv.ErrUnavailable
	}
	value := decodeOpenBaoDatabaseData(raw, access.Selector.Key)
	deadline, _ := ctx.Deadline()
	if value == "" || ctx.Err() != nil || !time.Now().Before(deadline) {
		return "", vaultkv.ErrUnavailable
	}
	return value, nil
}

func earlierOpenBaoDatabaseDataDeadline(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

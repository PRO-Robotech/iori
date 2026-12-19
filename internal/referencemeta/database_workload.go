// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package referencemeta

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// DatabaseWorkloadPath is the external database owner's runtime metadata endpoint.
const DatabaseWorkloadPath = "/v1/read-workload-database-bindings"

const (
	databaseWorkloadVersion     = 1
	databaseWorkloadItems       = 32
	databaseWorkloadRequestMax  = 32 << 10
	databaseWorkloadResponseMax = 128 << 10
	databaseWorkloadBudget      = 3 * time.Second
	databaseWorkloadTTL         = 3 * time.Second
	databaseWorkloadClockSkew   = 5 * time.Second
)

// DatabaseWorkloadConfig pins the owner and the external Vault KV v2 mounts
// where it may resolve references. Vault is the primary observation endpoint.
type DatabaseWorkloadConfig struct {
	InstallationID string
	Vault          vaultkv.Endpoint
	Mounts         []string
	Owner          ownerhttp.Config
	// EnvironmentScoped requires the installed Environment's derived OpenBao
	// namespace and enrollment. Vault still pins the primary workload endpoint.
	EnvironmentScoped bool
}

// DatabaseWorkloadSelector identifies a logical database binding from the
// sealed plan. Version belongs to the database owner and is opaque to Iori.
type DatabaseWorkloadSelector struct {
	Slot     string `json:"slot"`
	SourceID string `json:"sourceId"`
	Version  string `json:"version"`
	Key      string `json:"key"`
}

type DatabaseWorkloadQuery struct {
	Scope            workloaddelivery.Scope `json:"scope"`
	ServiceAccountID string                 `json:"serviceAccountId"`
	ClientID         string                 `json:"clientId"`
	// PrepareSpecDigest selects the accepted declaration before launch
	// coordinates are known. Only a provisioner may use this mode.
	PrepareSpecDigest string                     `json:"prepareSpecDigest,omitempty"`
	Selectors         []DatabaseWorkloadSelector `json:"selectors"`
}

// Preparing distinguishes an accepted declaration from a sealed plan.
func (q DatabaseWorkloadQuery) Preparing() bool { return q.PrepareSpecDigest != "" }

type DatabaseWorkloadReader interface {
	ReadWorkloadBindings(context.Context, DatabaseWorkloadQuery) ([]DatabaseWorkloadBinding, error)
}

// DatabaseWorkloadBinding carries the owner's applied mapping and its stable
// durable source witness. The caller compares the physical reference to the
// sealed plan before granting access.
type DatabaseWorkloadBinding struct {
	Selector       DatabaseWorkloadSelector
	Vault          vaultkv.Endpoint
	Reference      workloaddelivery.Reference
	SourceRevision string
	SourceDigest   string
	Enrollment     databaseidentity.OpenBaoEnrollment
}

// DatabaseWorkloadClient obtains authoritative runtime metadata over a separate
// TLS 1.3 mTLS channel. The external responder verifies the caller role, selects
// the mapping from its durable live registry, and authorizes the installed
// workload identity for every exact selector. This channel carries metadata.
// The request contains version, requestId and query. The canonical response
// echoes version and requestId, binds the SHA-256 digest of the exact request,
// and includes UTC measuredAt, readAt, expiresAt and one result per selector.
type DatabaseWorkloadClient struct {
	installation      string
	vault             vaultkv.Endpoint
	mounts            []string
	owner             *ownerhttp.Client
	timeout           time.Duration
	environmentScoped bool
}

func NewDatabaseWorkloadClient(cfg DatabaseWorkloadConfig) (*DatabaseWorkloadClient, error) {
	if !jwsv1.ValidID(cfg.InstallationID) || cfg.Vault.AuthMode != vaultkv.AuthProtectedOAuth || cfg.Vault.Validate() != nil ||
		(cfg.Owner.Path != "" && cfg.Owner.Path != DatabaseWorkloadPath) ||
		cfg.Owner.Timeout < 0 || cfg.Owner.Timeout > databaseWorkloadBudget {
		return nil, errInvalidConfig
	}
	ownerOrigin, err := ioriclient.NormalizeOrigin(cfg.Owner.Origin)
	vaultOrigin, vaultErr := ioriclient.NormalizeOrigin(cfg.Vault.Origin)
	if err != nil || vaultErr != nil || ownerOrigin != cfg.Owner.Origin || vaultOrigin != cfg.Vault.Origin || ownerOrigin == vaultOrigin ||
		len(cfg.Mounts) == 0 || !workloaddelivery.ValidDatabaseMounts(cfg.Vault, cfg.Mounts) {
		return nil, errInvalidConfig
	}
	if cfg.Owner.Timeout == 0 {
		cfg.Owner.Timeout = databaseWorkloadBudget
	}
	cfg.Owner.Path = DatabaseWorkloadPath
	cfg.Owner.MinTLSVersion = tls.VersionTLS13
	cfg.Owner.RequestLimit, cfg.Owner.ResponseLimit = databaseWorkloadRequestMax, databaseWorkloadResponseMax
	owner, err := ownerhttp.New(cfg.Owner)
	if err != nil {
		return nil, errInvalidConfig
	}
	return &DatabaseWorkloadClient{installation: cfg.InstallationID, vault: cfg.Vault, mounts: slices.Clone(cfg.Mounts),
		owner: owner, timeout: cfg.Owner.Timeout, environmentScoped: cfg.EnvironmentScoped}, nil
}

// ReadWorkloadBindings returns a complete set in selector order. A complete,
// fresh, authoritative denial returns nil with no error. An unverified
// response returns an error with no facts.
func (c *DatabaseWorkloadClient) ReadWorkloadBindings(ctx context.Context, query DatabaseWorkloadQuery) ([]DatabaseWorkloadBinding, error) {
	bindings, _, err := c.ReadWorkloadBindingsWithExpiry(ctx, query)
	return bindings, err
}

// ReadWorkloadBindingsWithExpiry also returns the owner's deadline for using
// the observation, including a definitive denial. An error has a zero deadline.
// The deadline is separate from the durable binding witness.
func (c *DatabaseWorkloadClient) ReadWorkloadBindingsWithExpiry(ctx context.Context, query DatabaseWorkloadQuery) ([]DatabaseWorkloadBinding, time.Time, error) {
	if c == nil || c.owner == nil || ctx == nil || ctx.Err() != nil || !c.acceptsWorkloadBindings(query) {
		return nil, time.Time{}, access.ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	id, err := uuid.NewRandom()
	if err != nil {
		return nil, time.Time{}, access.ErrUnavailable
	}
	request := databaseWorkloadRequest{Version: databaseWorkloadVersion, RequestID: id.String(), Query: query}
	body, err := encodeDatabaseWorkload(request)
	if err != nil || ctx.Err() != nil {
		return nil, time.Time{}, access.ErrUnavailable
	}
	started := time.Now()
	raw, err := c.owner.Post(ctx, body)
	if err != nil || ctx.Err() != nil {
		return nil, time.Time{}, access.ErrUnavailable
	}
	defer clear(raw)
	result, expiresAt, err := c.decodeWorkloadBindings(raw, request, databaseWorkloadDigest(body), started)
	if ctx.Err() != nil || (err == nil && !time.Now().Before(expiresAt)) {
		return nil, time.Time{}, access.ErrUnavailable
	}
	return result, expiresAt, err
}

func (c *DatabaseWorkloadClient) acceptsWorkloadBindings(query DatabaseWorkloadQuery) bool {
	return acceptsDatabaseWorkloadBindings(query, c.installation, c.vault.Namespace)
}

func acceptsDatabaseWorkloadBindings(query DatabaseWorkloadQuery, installation, vaultNamespace string) bool {
	validScope := query.Scope.Valid()
	if query.Preparing() {
		validScope = query.Scope.ValidForPreparation() && workloaddelivery.ValidMaterialDigest(query.PrepareSpecDigest)
	}
	if !validScope || query.Scope.InstallationID != installation || query.Scope.VaultNamespace != vaultNamespace ||
		!jwsv1.ValidID(query.ServiceAccountID) || !jwsv1.ValidID(query.ClientID) ||
		len(query.Selectors) == 0 || len(query.Selectors) > databaseWorkloadItems {
		return false
	}
	seen := make(map[string]struct{}, len(query.Selectors))
	for _, selector := range query.Selectors {
		if !validDatabaseWorkloadSelector(selector) {
			return false
		}
		if _, exists := seen[selector.Slot]; exists {
			return false
		}
		seen[selector.Slot] = struct{}{}
	}
	return true
}

func validDatabaseWorkloadSelector(selector DatabaseWorkloadSelector) bool {
	return envName.MatchString(selector.Slot) && opaqueID.MatchString(selector.SourceID) &&
		opaqueID.MatchString(selector.Version) && vaultinput.ValidKey(selector.Key)
}

type databaseWorkloadRequest struct {
	Version   int                   `json:"version"`
	RequestID string                `json:"requestId"`
	Query     DatabaseWorkloadQuery `json:"query"`
}

type databaseWorkloadResponse struct {
	Version       int                    `json:"version"`
	RequestID     string                 `json:"requestId"`
	RequestDigest string                 `json:"requestDigest"`
	MeasuredAt    time.Time              `json:"measuredAt"`
	ReadAt        time.Time              `json:"readAt"`
	ExpiresAt     time.Time              `json:"expiresAt"`
	Items         []databaseWorkloadItem `json:"items"`
}

type databaseWorkloadItem struct {
	Selector DatabaseWorkloadSelector `json:"selector"`
	Result   string                   `json:"result"`
	Binding  *databaseWorkloadBinding `json:"binding,omitempty"`
}

type databaseWorkloadBinding struct {
	Vault          databaseWorkloadVault               `json:"vault"`
	Reference      workloaddelivery.Reference          `json:"reference"`
	SourceRevision string                              `json:"sourceRevision"`
	SourceDigest   string                              `json:"sourceDigest"`
	Enrollment     *databaseidentity.OpenBaoEnrollment `json:"enrollment,omitempty"`
}

type databaseWorkloadVault struct {
	Origin    string           `json:"origin"`
	JWTMount  string           `json:"jwtMount"`
	KVMount   string           `json:"kvMount"`
	Namespace string           `json:"namespace"`
	AuthMode  vaultkv.AuthMode `json:"authMode"`
}

func encodeDatabaseWorkload(value any) ([]byte, error) {
	jsonBody, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return jcs.Transform(jsonBody)
}

func databaseWorkloadDigest(raw []byte) string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256(raw))
}

func (c *DatabaseWorkloadClient) decodeWorkloadBindings(raw []byte, request databaseWorkloadRequest, digest string,
	started time.Time,
) ([]DatabaseWorkloadBinding, time.Time, error) {
	var reply databaseWorkloadResponse
	if len(raw) > databaseWorkloadResponseMax || !jwsv1.DecodeCanonical(raw, &reply) || reply.Version != request.Version ||
		reply.RequestID != request.RequestID || reply.RequestDigest != digest ||
		len(reply.Items) != len(request.Query.Selectors) {
		return nil, time.Time{}, access.ErrUnavailable
	}
	bindings, err := c.matchWorkloadBindings(request.Query, reply.Items)
	if err != nil || !reply.fresh(started, time.Now()) {
		return nil, time.Time{}, access.ErrUnavailable
	}
	return bindings, reply.ExpiresAt, nil
}

func (reply databaseWorkloadResponse) fresh(started, completed time.Time) bool {
	return reply.MeasuredAt.Location() == time.UTC && reply.ReadAt.Location() == time.UTC && reply.ExpiresAt.Location() == time.UTC &&
		!reply.MeasuredAt.IsZero() && !reply.MeasuredAt.Before(started.Add(-databaseWorkloadClockSkew)) &&
		!reply.ReadAt.Before(reply.MeasuredAt) && !reply.ReadAt.After(completed.Add(databaseWorkloadClockSkew)) &&
		reply.ReadAt.Before(reply.ExpiresAt) && !reply.ExpiresAt.After(reply.MeasuredAt.Add(databaseWorkloadTTL)) && completed.Before(reply.ExpiresAt)
}

func (c *DatabaseWorkloadClient) matchWorkloadBindings(query DatabaseWorkloadQuery, items []databaseWorkloadItem) ([]DatabaseWorkloadBinding, error) {
	selectors := query.Selectors
	positions := make(map[DatabaseWorkloadSelector]int, len(selectors))
	for i, selector := range selectors {
		positions[selector] = i
	}
	bindings := make([]DatabaseWorkloadBinding, len(selectors))
	denied := false
	for _, item := range items {
		position, found := positions[item.Selector]
		if !found {
			return nil, access.ErrUnavailable
		}
		delete(positions, item.Selector)
		if item.Result == missingOrMismatch && item.Binding == nil {
			denied = true
			continue
		}
		if item.Result != confirmed || item.Binding == nil {
			return nil, access.ErrUnavailable
		}
		binding := item.Binding
		if (binding.Enrollment != nil) != c.environmentScoped {
			return nil, access.ErrUnavailable
		}
		fact := DatabaseWorkloadBinding{Selector: item.Selector, Vault: vaultkv.Endpoint(binding.Vault), Reference: binding.Reference,
			SourceRevision: binding.SourceRevision, SourceDigest: binding.SourceDigest}
		if binding.Enrollment != nil {
			fact.Enrollment = *binding.Enrollment
		}
		if !fact.validForWorkload(c.vault, c.mounts, query.Scope, c.environmentScoped) {
			return nil, access.ErrUnavailable
		}
		bindings[position] = fact
	}
	if denied {
		return nil, nil
	}
	return bindings, nil
}

// ValidFor checks a binding in the primary workload namespace.
func (binding DatabaseWorkloadBinding) ValidFor(expected vaultkv.Endpoint, mounts []string) bool {
	return binding.Enrollment == (databaseidentity.OpenBaoEnrollment{}) && binding.validForEndpoint(expected, mounts)
}

// ValidForScope checks an Environment-scoped binding against the installed
// primary workload endpoint and a specific sealed or preparation scope.
func (binding DatabaseWorkloadBinding) ValidForScope(expected vaultkv.Endpoint, mounts []string, scope workloaddelivery.Scope) bool {
	if expected.AuthMode != vaultkv.AuthProtectedOAuth || expected.Validate() != nil || binding.Vault.Validate() != nil ||
		scope.VaultNamespace != expected.Namespace || (!scope.Valid() && !scope.ValidForPreparation()) ||
		!binding.Enrollment.Valid() || !validDatabaseWorkloadSelector(binding.Selector) {
		return false
	}
	namespace := databaseidentity.OpenBaoNamespace(scope.InstallationID, scope.AccountID, scope.ProjectID, scope.ApplicationID, scope.EnvironmentID)
	if namespace == "" || namespace == expected.Namespace {
		return false
	}
	expected.Namespace = namespace
	return binding.validForEndpoint(expected, mounts)
}

func (binding DatabaseWorkloadBinding) validForWorkload(expected vaultkv.Endpoint, mounts []string, scope workloaddelivery.Scope, environmentScoped bool) bool {
	if environmentScoped {
		return binding.ValidForScope(expected, mounts, scope)
	}
	return binding.ValidFor(expected, mounts)
}

func (binding DatabaseWorkloadBinding) validForEndpoint(expected vaultkv.Endpoint, mounts []string) bool {
	endpoint := binding.Vault
	expected.KVMount = endpoint.KVMount
	mount, _, _ := strings.Cut(binding.Reference.Path, "/data/")
	revision, err := strconv.ParseInt(binding.SourceRevision, 10, 64)
	return slices.Contains(mounts, endpoint.KVMount) && endpoint == expected && binding.Reference.Valid() &&
		mount == endpoint.KVMount &&
		err == nil && revision > 0 && strconv.FormatInt(revision, 10) == binding.SourceRevision &&
		workloaddelivery.ValidMaterialDigest(binding.SourceDigest)
}

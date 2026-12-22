// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package metricsattempt spends previously verified ApplicationMetrics_Read
// proofs using a shared, installation-scoped OpenBao KV v2 registry.
package metricsattempt

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"maps"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/metricsgrant"
)

const (
	// MaxProofLifetime bounds the interval between Gateway issuance and expiry.
	MaxProofLifetime = metricsgrant.Lifetime
	// The issuer, replicas and recovery controller each need a clock within
	// one second of the same time reference.
	clockSkew      = metricsgrant.ClockSkew
	attemptTimeout = 2 * time.Second
	maxConcurrent  = 8
	maxCASAttempts = 4
	shardCount     = 64
	shardCapacity  = 128

	// Mount is the dedicated KV v2 mount for metrics admission.
	Mount = "iori-metrics-attempts"
)

var (
	ErrInvalid          = errors.New("invalid metrics attempt")
	ErrUnavailable      = errors.New("metrics attempt registry unavailable")
	ErrPermissionDenied = errors.New("metrics attempt registry permission denied")
	ErrCapacity         = errors.New("metrics attempt registry capacity exceeded")

	errCASConflict = errors.New("metrics attempt registry version changed")
	installation   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	requestIDForm  = regexp.MustCompile(`^[A-Z2-7]{26}$`)
)

// Consumer accepts only the coordinates of a proof whose signature, route,
// original permissions and lifetime were verified by the caller. Dispatch is
// permitted only on true, nil. A grant lost after consumption stays spent.
type Consumer interface {
	Consume(ctx context.Context, installationID, requestID string, expiresAt time.Time) (bool, error)
}

type Config struct {
	InstallationID string
	Generation     string
	Origin         string
	// FenceAt comes from the installed recovery profile independently of
	// OpenBao. Every restore or reset must disable dispatch on the old
	// generation and fence its writers before enabling a new generation.
	FenceAt time.Time
	// AgentTokenFile is the protected, memory-backed file sink of the dedicated
	// OpenBao Agent Kubernetes Auth role. Keep the token out of static profiles.
	AgentTokenFile   string
	ServerSPKISHA256 [sha256.Size]byte
	// LoadTLS reads the installed trust and client certificate for each new
	// connection. It must read local trusted material and return promptly.
	LoadTLS func() (*tls.Config, error)
}

type Client struct {
	installationID string
	acceptAfter    time.Time
	paths          [shardCount]string
	metadata       map[string]string
	tokenFile      string
	http           *http.Client
	slots          chan struct{}
}

var _ Consumer = (*Client)(nil)

// New binds the client to a single installation and a new or existing fenced
// generation. The platform controller seeds its shards before dispatch with
// options.cas=0 and data.entries={} and binds their metadata to this profile.
// The controller grants only read/update on those exact data paths. KV must
// enforce CAS for data and metadata, retain one version and disable TTL.
func New(cfg Config) (*Client, error) {
	origin, err := ioriclient.NormalizeOrigin(cfg.Origin)
	paths, pathErr := ShardPaths(cfg.InstallationID, cfg.Generation)
	if err != nil || origin != cfg.Origin || pathErr != nil ||
		cfg.FenceAt.Unix() <= 0 || cfg.FenceAt.After(time.Now().Add(clockSkew)) || !validTokenFile(cfg.AgentTokenFile) ||
		cfg.ServerSPKISHA256 == ([sha256.Size]byte{}) || cfg.LoadTLS == nil {
		return nil, ErrInvalid
	}
	client, err := newOpenBaoClient(cfg.LoadTLS, cfg.ServerSPKISHA256)
	if err != nil {
		return nil, ErrInvalid
	}
	c := &Client{
		installationID: cfg.InstallationID, tokenFile: cfg.AgentTokenFile,
		acceptAfter: cfg.FenceAt.Add(MaxProofLifetime + 2*clockSkew),
		metadata:    ShardMetadata(cfg.InstallationID, cfg.Generation, cfg.FenceAt),
		http:        client, slots: make(chan struct{}, maxConcurrent),
	}
	for shard, path := range paths {
		c.paths[shard] = origin + "/v1/" + path
	}
	return c, nil
}

// ShardPaths returns the exact OpenBao KV data paths for one independently
// assigned generation. The platform controller uses the same paths to seed
// records and install ACLs before permitting access.
func ShardPaths(installationID, generation string) ([shardCount]string, error) {
	var paths [shardCount]string
	if !installation.MatchString(installationID) || !jwsv1.ValidJTI(generation) {
		return paths, ErrInvalid
	}
	prefix := Mount + "/data/" + installationID + "/" + generation + "/"
	for shard := range paths {
		paths[shard] = prefix + hex.EncodeToString([]byte{byte(shard)})
	}
	return paths, nil
}

// ShardMetadata binds a preseeded shard to the immutable installed epoch
// and the exact externally confirmed cutoff. Reading a shard never supplies
// the trusted generation or cutoff. Only cold bootstrap sets these fields.
func ShardMetadata(installationID, generation string, fenceAt time.Time) map[string]string {
	return map[string]string{
		"installation_id": installationID,
		"generation":      generation,
		"fence_at":        fenceAt.UTC().Format(time.RFC3339Nano),
	}
}

// MatchesShardMetadata compares the KV response with the installed binding.
func MatchesShardMetadata(value any, expected map[string]string) bool {
	metadata, ok := value.(map[string]any)
	if !ok || len(metadata) != len(expected) {
		return false
	}
	for name, attribute := range expected {
		if metadata[name] != attribute {
			return false
		}
	}
	return true
}

func validTokenFile(path string) bool {
	return len(path) > 1 && len(path) <= 4096 && filepath.IsAbs(path) && filepath.Clean(path) == path && !strings.ContainsRune(path, 0)
}

func (c *Client) Consume(ctx context.Context, installationID, requestID string, expiresAt time.Time) (bool, error) {
	if c == nil || c.http == nil || ctx == nil || installationID != c.installationID || !requestIDForm.MatchString(requestID) {
		return false, ErrInvalid
	}
	if ctx.Err() != nil {
		return false, ErrUnavailable
	}
	now := time.Now()
	if !now.Add(clockSkew).Before(expiresAt) || !c.acceptAfter.Before(expiresAt) {
		return false, nil
	}
	if expiresAt.After(now.Add(MaxProofLifetime + 2*clockSkew)) {
		return false, ErrInvalid
	}

	select {
	case c.slots <- struct{}{}:
		defer func() { <-c.slots }()
	default:
		return false, ErrCapacity
	}
	deadline := minTime(now.Add(attemptTimeout), expiresAt.Add(-clockSkew))
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	token, err := readAgentToken(c.tokenFile)
	if err != nil || ctx.Err() != nil {
		return false, ErrUnavailable
	}
	digest := sha256.Sum256([]byte(requestID))
	endpoint := c.paths[digest[0]%shardCount]
	id := hex.EncodeToString(digest[:])
	// Persist the upper bound in milliseconds to avoid rounding away part of
	// the replay protection interval.
	expiration := expiresAt.Add(time.Millisecond - time.Nanosecond).UnixMilli()

	for range maxCASAttempts {
		version, entries, err := c.read(ctx, endpoint, token)
		if err != nil {
			return false, err
		}
		if _, consumed := entries[id]; consumed {
			return false, nil
		}
		pruneBefore := time.Now().Add(-clockSkew).UnixMilli()
		maps.DeleteFunc(entries, func(_ string, expiry int64) bool { return expiry <= pruneBefore })
		if len(entries) >= shardCapacity {
			return false, ErrCapacity
		}
		entries[id] = expiration
		err = c.write(ctx, endpoint, token, version, entries)
		if errors.Is(err, errCASConflict) {
			continue
		}
		if err != nil {
			return false, err
		}
		if ctx.Err() != nil || !time.Now().Before(deadline) {
			return false, ErrUnavailable
		}
		return true, nil
	}
	return false, ErrUnavailable
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

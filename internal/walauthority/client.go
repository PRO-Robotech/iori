// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package walauthority reads current PostgreSQL configuration and remote WAL
// evidence from the installation's independent operations authority.
package walauthority

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	defaultTimeout = 2 * time.Second
	maxTimeout     = 3 * time.Second
	clockSkew      = 250 * time.Millisecond

	// Ordinary and heavy requests share the default eight connections.
	// A WAL client can use up to thirteen connections across these budgets.
	reportConnections = 3
	probeConnections  = 2
)

var (
	errInvalidConfig   = errors.New("invalid WAL authority configuration")
	errUnavailable     = errors.New("WAL authority unavailable")
	errInvalidResponse = errors.New("invalid WAL authority response")
	errApprovalChanged = errors.New("WAL authority approval is absent or changed")
	errFlushUnproven   = errors.New("designated standby flush is unproven")
	utcInstant         = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$`)
)

// Config pins the installation's WAL authority origin, TLS peer URI and trust
// roots. The authority authenticates the read-only Iori client certificate.
type Config struct {
	InstallationID    string
	Profile           Profile
	Origin            string
	PeerURI           string
	PeerSPKISHA256    [32]byte
	ClientCertificate tls.Certificate
	RootCAs           *x509.CertPool
	Timeout           time.Duration
}

type Client struct {
	installationID string
	profile        Profile
	timeout        time.Duration
	transport      *ownerhttp.Client
	reports        *ownerhttp.Client
	probes         *ownerhttp.Client

	mu         sync.Mutex
	generation uint64
	latest     wireApproval
	conflicted bool
}

var _ store.WALAuthority = (*Client)(nil)

func New(config Config) (*Client, error) {
	if config.Timeout == 0 {
		config.Timeout = defaultTimeout
	}
	if !wireID.MatchString(config.InstallationID) || !config.Profile.Valid() || config.Timeout < 0 || config.Timeout > maxTimeout {
		return nil, errInvalidConfig
	}
	transport, err := newTransport(config, 0)
	if err != nil {
		return nil, err
	}
	reports, err := newTransport(config, reportConnections)
	if err != nil {
		return nil, err
	}
	probes, err := newTransport(config, probeConnections)
	if err != nil {
		return nil, err
	}
	return &Client{
		installationID: config.InstallationID, profile: config.Profile, timeout: config.Timeout,
		transport: transport, reports: reports, probes: probes,
	}, nil
}

// ForDatabaseContract binds both calls to the same observed database,
// login and purpose. The owner also checks the mTLS caller's component.
func (c *Client) ForDatabaseContract(contract store.DatabaseContract, databaseOID, loginOID uint32) store.WALAuthority {
	if c == nil || !contract.Valid() || databaseOID == 0 || loginOID == 0 {
		return nil
	}
	return contractAuthority{c, wireContract{Contract: contract,
		DatabaseOID: strconv.FormatUint(uint64(databaseOID), 10),
		LoginOID:    strconv.FormatUint(uint64(loginOID), 10)}}
}

type contractAuthority struct {
	client *Client
	scope  wireContract
}

func (a contractAuthority) Open(ctx context.Context, primary store.Primary) (store.WALApproval, error) {
	approval, err := a.client.verify(ctx, wireRequest{Phase: contractOpenPhase, wireContract: a.scope, Primary: wirePrimary(primary)}, 0)
	if err != nil {
		return store.WALApproval{}, err
	}
	approval.Scope = a.scope.walScope()
	return approval, nil
}

func (a contractAuthority) Confirm(ctx context.Context, approval store.WALApproval, boundary store.WALBoundary) error {
	return a.client.confirm(ctx, approval, boundary, contractConfirmPhase, a.scope)
}

func (a contractAuthority) ReadWALReadiness(ctx context.Context, boundary store.WALBoundary) (primary, durability error) {
	_, primary, durability = a.client.readWALReadiness(ctx, boundary, contractReadinessPhase, a.scope, readinessMaxWait)
	return primary, durability
}

// ReadDatabaseGrant reads the catalog timestamp from the last reconciliation.
// It does not wait for standby flush or return an approval for a write.
func (a contractAuthority) ReadDatabaseGrant(ctx context.Context, boundary store.WALBoundary) (time.Time, error) {
	observedAt, err, _ := a.client.readWALReadiness(ctx, boundary, contractReadinessPhase, a.scope, 0)
	return observedAt, err
}

func (c *Client) Open(ctx context.Context, primary store.Primary) (store.WALApproval, error) {
	return c.verify(ctx, wireRequest{Phase: openPhase, Primary: wirePrimary(primary)}, 0)
}

func (c *Client) Confirm(ctx context.Context, approval store.WALApproval, boundary store.WALBoundary) error {
	return c.confirm(ctx, approval, boundary, confirmPhase, wireContract{})
}

func (c *Client) confirm(ctx context.Context, approval store.WALApproval, boundary store.WALBoundary, phase string, scope wireContract) error {
	insert := parseLSN(boundary.InsertLSN)
	if approval.Scope != scope.walScope() || approval.Generation == 0 || !validWALChannel(approval.Standby) || approval.Primary != boundary.Primary || insert == 0 {
		return store.ErrWALSampleIneligible
	}
	_, err := c.verify(ctx, wireRequest{
		Phase: phase, wireContract: scope, Primary: wirePrimary(boundary.Primary),
		Generation: strconv.FormatUint(approval.Generation, 10), StandbyChannel: approval.Standby, InsertLSN: boundary.InsertLSN,
	}, insert)
	return err
}

// ReadWALReadiness compares a sampled boundary with the owner's independent
// health publication and reports primary and durability availability.
func (c *Client) ReadWALReadiness(ctx context.Context, boundary store.WALBoundary) (primary, durability error) {
	_, primary, durability = c.readWALReadiness(ctx, boundary, readinessPhase, wireContract{}, readinessMaxWait)
	return primary, durability
}

func (c *Client) readWALReadiness(ctx context.Context, boundary store.WALBoundary, phase string, scope wireContract, maxWait time.Duration) (grant time.Time, primary, durability error) {
	if ctx == nil || c == nil || c.probes == nil {
		return time.Time{}, errUnavailable, nil
	}
	if phase == contractReadinessPhase && (!scope.valid() || !apiDatabaseContract(scope.Contract)) {
		return time.Time{}, store.ErrWALSampleIneligible, nil
	}
	serving := wirePrimary(boundary.Primary)
	if !serving.validServingIdentity() || parseLSN(boundary.InsertLSN) == 0 {
		return time.Time{}, store.ErrWALSampleIneligible, nil
	}
	call, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	id, err := uuid.NewRandom()
	if err != nil || call.Err() != nil {
		return time.Time{}, errUnavailable, nil
	}
	deadline, _ := call.Deadline()
	waitMillis := int(max(0, min(maxWait, time.Until(deadline)/2)).Milliseconds())
	packet := wireRequest{
		wireContract: scope,
		Version:      wireVersion, RequestID: id.String(), InstallationID: c.installationID,
		Phase: phase, Primary: serving, InsertLSN: boundary.InsertLSN, WaitMillis: &waitMillis,
	}
	// Reserve the probe transport for health requests. Metadata reads
	// stay on the request or report transport and never wait for WAL.
	if maxWait > 0 {
		call = store.WithReadinessProbe(call)
	}
	raw, _, err := c.read(call, packet)
	if err != nil {
		return time.Time{}, err, nil
	}
	reply, err := decodeReadinessResponse(raw, packet, c.profile)
	if err != nil {
		return time.Time{}, err, nil
	}
	if call.Err() != nil {
		return time.Time{}, errUnavailable, nil
	}
	grant, err = reply.validateObservation(time.Now())
	if err != nil {
		return time.Time{}, err, nil
	}
	switch reply.Status {
	case readinessReady:
		return grant, nil, nil
	case durabilityUnavailable:
		return grant, nil, errFlushUnproven
	default:
		return time.Time{}, errApprovalChanged, nil
	}
}

func (c *Client) verify(ctx context.Context, packet wireRequest, insert uint64) (_ store.WALApproval, failure error) {
	if c == nil || c.transport == nil {
		return store.WALApproval{}, errUnavailable
	}
	if packet.Primary.standbyName() == "" {
		return store.WALApproval{}, store.ErrWALSampleIneligible
	}
	call, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	attemptStarted := time.Now()
	stage, httpStatus := "preflight", 0
	var trace walHTTPTrace
	var started time.Time
	logger := slog.Default()
	if logger.Enabled(ctx, slog.LevelWarn) {
		call = trace.withContext(call)
		defer func() {
			if failure == nil {
				return
			}
			stage, dns := trace.failureDetails(stage, httpStatus, failure, started)
			logWALClientFailure(logger, ctx, call, packet, stage, httpStatus, attemptStarted, dns)
		}()
	}
	if call.Err() != nil {
		return store.WALApproval{}, errUnavailable
	}
	stage = "request_id_generation"
	id, err := uuid.NewRandom()
	if err != nil {
		return store.WALApproval{}, errUnavailable
	}
	packet.Version, packet.RequestID, packet.InstallationID = wireVersion, id.String(), c.installationID

	stage = "http_exchange"
	started = time.Now()
	raw, httpStatus, err := c.read(call, packet)
	if err != nil {
		return store.WALApproval{}, err
	}
	stage = "response_decode"
	response, err := decodeResponse(raw, packet.Phase, c.profile)
	if err != nil {
		return store.WALApproval{}, err
	}
	stage = "response_binding"
	observed, err := time.Parse(time.RFC3339Nano, response.ObservedAt)
	if err != nil || !utcInstant.MatchString(response.ObservedAt) || observed.Before(started.Add(-clockSkew)) ||
		observed.After(time.Now().Add(clockSkew)) || response.Version != packet.Version || response.RequestID != packet.RequestID ||
		response.InstallationID != packet.InstallationID || response.Phase != packet.Phase || !response.matchesContract(packet, time.Now()) {
		return store.WALApproval{}, errInvalidResponse
	}

	stage = "approval_validation"
	approval := response.Approval
	generation := approval.generation(c.profile)
	if generation == 0 {
		return store.WALApproval{}, errInvalidResponse
	}
	primary := approval.Primary
	if response.ServingAddress != nil {
		if !validKindAddressChange(primary.ServerAddress, *response.ServingAddress) {
			return store.WALApproval{}, errInvalidResponse
		}
		primary.ServerAddress = *response.ServingAddress
	}
	stage = "approval_high_water_mark"
	if err := c.observe(call, generation, approval); err != nil {
		return store.WALApproval{}, err
	}
	stage = "approval_binding"
	if primary != packet.Primary {
		return store.WALApproval{}, errApprovalChanged
	}
	if confirmsWAL(packet.Phase) {
		if approval.Generation != packet.Generation || approval.Standby.Channel != packet.StandbyChannel {
			return store.WALApproval{}, errApprovalChanged
		}
		stage = "flush_proof"
		if !response.Flush.proves(approval, insert) {
			return store.WALApproval{}, errFlushUnproven
		}
	}
	stage = "before_return"
	if call.Err() != nil {
		return store.WALApproval{}, errUnavailable
	}
	return store.WALApproval{Generation: generation, Primary: store.Primary(primary), Standby: approval.Standby.Channel}, nil
}

// The high-water mark only vetoes stale or equivocal live responses. A newer
// valid quorum record advances it even if that record rejects this request.
func (c *Client) observe(ctx context.Context, generation uint64, approval wireApproval) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ctx.Err() != nil {
		return errUnavailable
	}
	if generation < c.generation {
		return errApprovalChanged
	}
	if generation > c.generation {
		c.generation, c.latest, c.conflicted = generation, approval, false
	} else if c.latest != approval {
		c.conflicted = true
	}
	if c.conflicted {
		return errApprovalChanged
	}
	return nil
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"os"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

// CNPGNativeAuditCoverageEpoch enrolls one API process and namespace lifetime.
// ConfigurationSHA256 pins the dedicated policy and both audit.k8s.io/v1
// backends in blocking-strict mode, with both stages and full bodies enabled.
type CNPGNativeAuditCoverageEpoch struct {
	APIServer           CNPGWriterGuardAPIServer
	Namespace           NamespaceTarget
	ConfigurationSHA256 [sha256.Size]byte
}

// CNPGNativeAuditCoveragePeer pins a client authenticated by the listener's
// existing mTLS trust root. Certificates and keys must be unique to their role
// and the enrolled epoch.
type CNPGNativeAuditCoveragePeer struct {
	URI        string
	SPKISHA256 [sha256.Size]byte
}

type CNPGNativeAuditCoverageConfig struct {
	Epoch    CNPGNativeAuditCoverageEpoch
	Path     string
	Webhook  CNPGNativeAuditCoveragePeer
	Boundary CNPGNativeAuditCoveragePeer
}

// CNPGNativeAuditMetrics is a complete read of the process-lifetime audit
// metrics while ingress is closed and handlers are drained. SinkErrors sums
// all plugin series of apiserver_audit_error_total. Events and RejectedRequests
// are apiserver_audit_event_total and apiserver_audit_requests_rejected_total.
type CNPGNativeAuditMetrics struct {
	Events           uint64
	SinkErrors       uint64
	RejectedRequests uint64
}

// CNPGNativeAuditCheckpoint comes from the authenticated lifecycle owner that
// controls all routes to the enrolled process. At DrainedAt the owner has
// closed scoped ingress and drained every handler through both synchronous
// sinks, including handlers that outlived a client timeout. The fence stays
// closed through the check. The owner checks for rotation, sink or process
// discontinuities and excludes metrics resets throughout the epoch. It reports
// a missing metric snapshot as nil and latches any continuity fault.
type CNPGNativeAuditCheckpoint struct {
	Epoch         CNPGNativeAuditCoverageEpoch
	DrainedAt     time.Time
	Metrics       *CNPGNativeAuditMetrics
	Discontinuity bool
}

type CNPGNativeAuditBarrier struct {
	CNPGNativeAuditCheckpoint
	Challenge string
}

// CNPGNativeAuditCoverage reconciles the protected JSONL file with independently
// received webhook deliveries. An epoch can be armed once, before any protected
// request runs. Losing the collector loses the epoch's coverage.
type CNPGNativeAuditCoverage struct {
	cfg CNPGNativeAuditCoverageConfig

	mu        sync.Mutex
	file      *os.File
	fileInfo  os.FileInfo
	startedAt time.Time
	receipts  map[string]cnpgNativeAuditCoverageStages
	inFlight  int
	lastCut   int64
	failed    bool
}

func NewCNPGNativeAuditCoverage(cfg CNPGNativeAuditCoverageConfig) (*CNPGNativeAuditCoverage, error) {
	if !cfg.Epoch.APIServer.valid() || !cnpgWriterGuardNamespaceValid(cfg.Epoch.Namespace) ||
		cfg.Epoch.ConfigurationSHA256 == ([sha256.Size]byte{}) || !validCNPGNativeAuditPath(cfg.Path) ||
		!cfg.Webhook.valid() || !cfg.Boundary.valid() || cfg.Webhook.URI == cfg.Boundary.URI ||
		cfg.Webhook.SPKISHA256 == cfg.Boundary.SPKISHA256 || cfg.Boundary.SPKISHA256 == cfg.Epoch.APIServer.SPKISHA256 {
		return nil, dborderowner.ErrInvalid
	}
	return &CNPGNativeAuditCoverage{cfg: cfg}, nil
}

func (p CNPGNativeAuditCoveragePeer) valid() bool {
	return ownerhttp.ValidPeerURI(p.URI) && p.SPKISHA256 != ([sha256.Size]byte{})
}

func (p CNPGNativeAuditCoveragePeer) matches(state *tls.ConnectionState) bool {
	if state == nil || state.Version < tls.VersionTLS12 || !ownerhttp.PeerValidAt(*state, time.Now()) {
		return false
	}
	leaf := state.PeerCertificates[0]
	return ownerhttp.MatchesPeerURI(leaf, p.URI) && sha256.Sum256(leaf.RawSubjectPublicKeyInfo) == p.SPKISHA256
}

func (c *CNPGNativeAuditCoverage) validCheckpoint(point CNPGNativeAuditCheckpoint) bool {
	now := time.Now()
	return point.Epoch == c.cfg.Epoch && !point.DrainedAt.IsZero() && !point.DrainedAt.After(now) &&
		now.Sub(point.DrainedAt) <= cnpgWriterGuardMaxExchange
}

// Arm records the authenticated start before the lifecycle owner opens
// ingress. The file must already exist as the empty active audit sink. Its
// descriptor stays open to pin the inode and prevent reuse during the epoch.
func (c *CNPGNativeAuditCoverage) Arm(peer *tls.ConnectionState, start CNPGNativeAuditCheckpoint) error {
	if !c.cfg.Boundary.matches(peer) || !c.validCheckpoint(start) {
		return dborderowner.ErrDenied
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failed || c.file != nil {
		return dborderowner.ErrUnavailable
	}
	if start.Discontinuity || start.Metrics != nil && *start.Metrics != (CNPGNativeAuditMetrics{}) {
		c.failed = true
		return dborderowner.ErrUnavailable
	}
	if start.Metrics == nil {
		return dborderowner.ErrUnavailable
	}
	file, err := openCNPGNativeAuditFile(c.cfg.Path)
	if err != nil {
		return err
	}
	info, err := file.Stat()
	if err != nil || info.Size() != 0 {
		c.failed = true
		file.Close()
		return dborderowner.ErrUnavailable
	}
	c.file, c.fileInfo, c.startedAt = file, info, start.DrainedAt.UTC()
	c.receipts = make(map[string]cnpgNativeAuditCoverageStages)
	return nil
}

// IntakeReady checks the dedicated file before the lifecycle owner starts
// coverage. A new process can receive the arm exchange once the file is empty
// and securely readable.
func (c *CNPGNativeAuditCoverage) IntakeReady() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failed {
		return false
	}
	if c.file != nil {
		return c.activeEpoch()
	}
	file, err := openCNPGNativeAuditFile(c.cfg.Path)
	if err != nil {
		return false
	}
	defer file.Close()
	info, err := file.Stat()
	return err == nil && info.Size() == 0
}

// Armed reports whether lifecycle enrollment is active and its original
// file is still available. Each cut requires a fresh barrier independently.
func (c *CNPGNativeAuditCoverage) Armed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.failed && c.file != nil && c.activeEpoch()
}

func (c *CNPGNativeAuditCoverage) activeEpoch() bool {
	file, err := openCNPGNativeAuditFile(c.cfg.Path)
	if err != nil {
		c.failed = true
		return false
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || info.Size() < c.lastCut || !os.SameFile(c.fileInfo, info) {
		c.failed = true
		return false
	}
	return true
}

func (c *CNPGNativeAuditCoverage) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failed = true
	c.receipts = nil
	if c.file == nil {
		return nil
	}
	err := c.file.Close()
	c.file = nil
	return err
}

// CNPGNativeAuditVerifiedPrefix can supply the existing cut format for its
// challenge once both audit sinks and the lifecycle boundary have agreed.
type CNPGNativeAuditVerifiedPrefix struct {
	epoch                   CNPGNativeAuditCoverageEpoch
	challenge               string
	from, through, observed time.Time
	bytes                   int
	digest                  [sha256.Size]byte
}

func (p CNPGNativeAuditVerifiedPrefix) covers(server CNPGWriterGuardAPIServer, scope NamespaceTarget, challenge string) bool {
	return p.epoch.APIServer == server && p.challenge == challenge && cnpgNativeAuditCoversNamespace(p.epoch.Namespace, scope)
}

func (p CNPGNativeAuditVerifiedPrefix) NativeCut(query CNPGNativeAuditCutQuery) (CNPGNativeAuditCut, error) {
	scope := query.Create.Target.NamespaceTarget
	if query.Create == (CNPGCreateAuditQuery{}) {
		scope = query.Qualification.Target.NamespaceTarget
	}
	if !p.covers(query.APIServer, scope, query.Challenge) {
		return CNPGNativeAuditCut{}, dborderowner.ErrDenied
	}
	cut := CNPGNativeAuditCut{Query: query, CoveredFrom: p.from, CoveredThrough: p.through, ObservedAt: p.observed,
		PrefixBytes: p.bytes, PrefixSHA256: p.digest}
	if _, err := CNPGNativeAuditCutProofBody(cut); err != nil {
		return CNPGNativeAuditCut{}, err
	}
	return cut, nil
}

func (p CNPGNativeAuditVerifiedPrefix) WriterGuardCut(query CNPGWriterGuardAuditCutQuery) (CNPGWriterGuardAuditCut, error) {
	if !p.covers(query.APIServer, query.Target.NamespaceTarget, query.Challenge) {
		return CNPGWriterGuardAuditCut{}, dborderowner.ErrDenied
	}
	cut := CNPGWriterGuardAuditCut{Query: query, CoveredFrom: p.from, CoveredThrough: p.through, ObservedAt: p.observed,
		PrefixBytes: p.bytes, PrefixSHA256: p.digest}
	if _, err := CNPGWriterGuardAuditCutProofBody(cut); err != nil {
		return CNPGWriterGuardAuditCut{}, err
	}
	return cut, nil
}

// VerifyPrefix verifies every event from byte zero through an independently
// closed barrier. Both sinks supply receipts and the process-lifetime counter
// cross-checks the number of delivered events.
func (c *CNPGNativeAuditCoverage) VerifyPrefix(ctx context.Context, peer *tls.ConnectionState, barrier CNPGNativeAuditBarrier) (CNPGNativeAuditVerifiedPrefix, error) {
	var none CNPGNativeAuditVerifiedPrefix
	if !c.cfg.Boundary.matches(peer) || !jwsv1.ValidJTI(barrier.Challenge) || !c.validCheckpoint(barrier.CNPGNativeAuditCheckpoint) {
		return none, dborderowner.ErrDenied
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if ctx == nil || ctx.Err() != nil || c.failed || c.file == nil || barrier.DrainedAt.Before(c.startedAt) {
		return none, dborderowner.ErrUnavailable
	}
	if barrier.Discontinuity {
		c.failed = true
		return none, dborderowner.ErrUnavailable
	}
	if barrier.Metrics == nil {
		return none, dborderowner.ErrUnavailable
	}
	if barrier.Metrics.SinkErrors != 0 || barrier.Metrics.RejectedRequests != 0 || c.inFlight != 0 ||
		barrier.Metrics.Events != 2*uint64(len(c.receipts)) {
		c.failed = true
		return none, dborderowner.ErrUnavailable
	}
	if len(c.receipts) == 0 {
		return none, dborderowner.ErrUnavailable
	}
	info, err := c.file.Stat()
	if err != nil || info.Size() <= 0 || info.Size() > cnpgWriterGuardMaxAuditFile {
		c.failed = true
		return none, dborderowner.ErrUnavailable
	}
	raw := make([]byte, int(info.Size()))
	defer clear(raw)
	_, err = c.file.ReadAt(raw, 0)
	match := err == nil && c.matchesAuditFile(ctx, raw, barrier.DrainedAt.UTC())
	digest := sha256.Sum256(raw)
	if ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	if !match || !c.isActiveFile(info.Size()) {
		c.failed = true
		return none, dborderowner.ErrUnavailable
	}
	if ctx.Err() != nil || !c.cfg.Boundary.matches(peer) {
		return none, dborderowner.ErrUnavailable
	}
	c.lastCut = info.Size()
	return CNPGNativeAuditVerifiedPrefix{epoch: c.cfg.Epoch, challenge: barrier.Challenge, from: c.startedAt, through: barrier.DrainedAt.UTC(),
		observed: time.Now().UTC(), bytes: len(raw), digest: digest}, nil
}

func (c *CNPGNativeAuditCoverage) isActiveFile(size int64) bool {
	file, err := openCNPGNativeAuditFile(c.cfg.Path)
	if err != nil {
		return false
	}
	defer file.Close()
	info, err := file.Stat()
	return err == nil && info.Size() == size && os.SameFile(c.fileInfo, info)
}

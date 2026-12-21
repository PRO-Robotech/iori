// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

// CNPGKindQualificationAuditFloor is the sum of the required audit windows
// for a sequential four-object qualification. The caller also needs time
// for the native requests and independent reads.
const CNPGKindQualificationAuditFloor = cnpgResourceCount * cnpgAuditClockSkew

// CNPGKindAuditSample is read directly from the pinned single kube-apiserver.
// Requests and MetadataRequests count evaluations at the two emitting levels.
// Events counts stages before the blocking-strict backend writes them.
type CNPGKindAuditSample struct {
	Epoch                      CNPGNativeAuditCoverageEpoch
	ProcessStart               time.Time
	Requests, MetadataRequests uint64
	CNPGNativeAuditMetrics
}

type ReadCNPGKindAuditSample func(context.Context) (CNPGKindAuditSample, error)

// CNPGKindAuditWindow witnesses a completed, immutable prefix for positive
// CREATE evidence on a single Kind control plane. It does not assert that
// ingress has stopped or that a request absent from the file has failed.
// The independent lifecycle and webhook protocol remains mandatory for the
// externally fenced authority.
type CNPGKindAuditWindow struct {
	mu             sync.Mutex
	epoch          CNPGNativeAuditCoverageEpoch
	path           string
	sample         ReadCNPGKindAuditSample
	file           *os.File
	info           os.FileInfo
	last           CNPGKindAuditSample
	start, through time.Time
	size           int
	digest         [sha256.Size]byte
	certified      CNPGKindAuditSample
	certifiedIDs   map[string]struct{}
	failed         atomic.Bool
	ready          atomic.Bool
}

// CNPGKindAuditStart is sealed before the first CNPG CREATE. The native file
// may already contain complete Metadata exchanges for Secret provisioning.
// A restart revalidates the prefix in the same process, source and namespace.
type CNPGKindAuditStart struct {
	Epoch                     CNPGNativeAuditCoverageEpoch
	ProcessStart, CoveredFrom time.Time
	Source                    [sha256.Size]byte
}

func (w *CNPGKindAuditWindow) Start() (CNPGKindAuditStart, error) {
	if w == nil {
		return CNPGKindAuditStart{}, dborderowner.ErrUnavailable
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.failed.Load() || w.file == nil || w.last.ProcessStart.IsZero() || w.start.Before(w.last.ProcessStart) {
		return CNPGKindAuditStart{}, dborderowner.ErrUnavailable
	}
	source, err := cnpgAuditFileIdentity(w.file)
	if err != nil {
		return CNPGKindAuditStart{}, err
	}
	return CNPGKindAuditStart{Epoch: w.epoch, ProcessStart: w.last.ProcessStart, CoveredFrom: w.start, Source: source}, nil
}

func ResumeCNPGKindAuditWindow(ctx context.Context, epoch CNPGNativeAuditCoverageEpoch, path string, sample ReadCNPGKindAuditSample, initial CNPGKindAuditStart) (*CNPGKindAuditWindow, error) {
	if initial.Epoch != epoch || initial.ProcessStart.IsZero() || initial.CoveredFrom.Before(initial.ProcessStart) ||
		initial.CoveredFrom.After(time.Now()) || initial.Source == ([sha256.Size]byte{}) {
		return nil, dborderowner.ErrDenied
	}
	return openCNPGKindWindow(ctx, epoch, path, sample, &initial)
}

func (w *CNPGKindAuditWindow) resume(ctx context.Context, initial CNPGKindAuditStart) error {
	identity, err := cnpgAuditFileIdentity(w.file)
	if err != nil || identity != initial.Source {
		return dborderowner.ErrDenied
	}
	info, err := w.file.Stat()
	if err != nil {
		return dborderowner.ErrUnavailable
	}
	w.info = info
	w.start, w.through = initial.CoveredFrom.UTC(), initial.CoveredFrom.UTC()
	w.last.ProcessStart = initial.ProcessStart.UTC()
	_, raw, err := w.inspect(ctx)
	clear(raw)
	return err
}

func OpenCNPGKindAuditWindow(ctx context.Context, epoch CNPGNativeAuditCoverageEpoch, path string, sample ReadCNPGKindAuditSample) (*CNPGKindAuditWindow, error) {
	return openCNPGKindWindow(ctx, epoch, path, sample, nil)
}

func openCNPGKindWindow(ctx context.Context, epoch CNPGNativeAuditCoverageEpoch, path string, sample ReadCNPGKindAuditSample, initial *CNPGKindAuditStart) (*CNPGKindAuditWindow, error) {
	if ctx == nil || !epoch.APIServer.valid() || !cnpgWriterGuardNamespaceValid(epoch.Namespace) ||
		epoch.ConfigurationSHA256 == ([sha256.Size]byte{}) || !validCNPGNativeAuditPath(path) || sample == nil {
		return nil, dborderowner.ErrInvalid
	}
	file, err := openCNPGNativeAuditFile(path)
	if err != nil {
		return nil, err
	}
	w := &CNPGKindAuditWindow{file: file, path: path, epoch: epoch, sample: sample}
	if initial == nil {
		err = w.initialize(ctx)
	} else {
		err = w.resume(ctx, *initial)
	}
	if err != nil {
		file.Close()
		return nil, err
	}
	w.ready.Store(true)
	return w, nil
}

func (w *CNPGKindAuditWindow) initialize(ctx context.Context) error {
	before, err := w.read(ctx)
	if err != nil || before.Requests != 0 || before.Events != 2*before.MetadataRequests {
		return dborderowner.ErrUnavailable
	}
	info, err := w.file.Stat()
	if err != nil {
		return dborderowner.ErrUnavailable
	}
	w.info = info
	if before.MetadataRequests != 0 {
		w.start, w.through = before.ProcessStart, before.ProcessStart
		_, raw, err := w.inspect(ctx)
		clear(raw)
		if err != nil || w.last.Requests != 0 {
			return dborderowner.ErrUnavailable
		}
		return nil
	}
	w.start = time.Now().UTC()
	after, err := w.read(ctx)
	if err != nil || before != after || !w.currentFile(0) || ctx.Err() != nil {
		return dborderowner.ErrUnavailable
	}
	w.through = w.start
	return nil
}

func (w *CNPGKindAuditWindow) read(ctx context.Context) (CNPGKindAuditSample, error) {
	var none CNPGKindAuditSample
	if ctx == nil || ctx.Err() != nil || w.failed.Load() || w.file == nil {
		return none, dborderowner.ErrUnavailable
	}
	s, err := w.sample(ctx)
	if errors.Is(err, dborderowner.ErrDenied) {
		w.failed.Store(true)
	}
	if err != nil || ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	s.ProcessStart = s.ProcessStart.UTC()
	if s.Epoch != w.epoch || s.ProcessStart.IsZero() || s.ProcessStart.After(time.Now()) ||
		(!w.last.ProcessStart.IsZero() && s.ProcessStart != w.last.ProcessStart) ||
		s.Requests < w.last.Requests || s.MetadataRequests < w.last.MetadataRequests || s.Events < w.last.Events ||
		s.Requests > cnpgNativeAuditMaxExchanges || s.MetadataRequests > cnpgNativeAuditMaxExchanges-s.Requests ||
		s.Events > 2*cnpgNativeAuditMaxExchanges || s.SinkErrors != 0 || s.RejectedRequests != 0 {
		w.failed.Store(true)
		return none, dborderowner.ErrUnavailable
	}
	w.last = s
	return s, nil
}

func (w *CNPGKindAuditWindow) readFile() ([]byte, error) {
	info, err := w.file.Stat()
	if err != nil || info.Size() < int64(w.size) || info.Size() > cnpgWriterGuardMaxAuditFile {
		w.failed.Store(true)
		return nil, dborderowner.ErrUnavailable
	}
	raw := make([]byte, info.Size())
	if len(raw) > 0 {
		if _, err := w.file.ReadAt(raw, 0); err != nil {
			clear(raw)
			return nil, dborderowner.ErrUnavailable
		}
	}
	if w.size > 0 && sha256.Sum256(raw[:w.size]) != w.digest {
		clear(raw)
		w.failed.Store(true)
		return nil, dborderowner.ErrUnavailable
	}
	return raw, nil
}

// currentFile checks the trusted name and its identity after a file read. An
// append to the same inode can race the read and is retriable.
func (w *CNPGKindAuditWindow) currentFile(size int64) bool {
	active, err := openCNPGNativeAuditFile(w.path)
	if err != nil {
		w.failed.Store(true)
		return false
	}
	defer active.Close()
	live, err := active.Stat()
	if err != nil || !os.SameFile(w.info, live) || live.Size() < size {
		w.failed.Store(true)
		return false
	}
	return live.Size() == size
}

func (w *CNPGKindAuditWindow) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.failed.Store(true)
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}

// ReadObservation returns only the requested original event, never a reusable
// attestation of absence. A caller must still corroborate that event against
// the admission dispatch and the object read directly from Kubernetes.
func (w *CNPGKindAuditWindow) ReadObservation(ctx context.Context, query CNPGNativeAuditCutQuery) (CNPGKindAuditObservation, error) {
	var none CNPGKindAuditObservation
	if w == nil || !jwsv1.ValidJTI(query.Challenge) || query.APIServer != w.epoch.APIServer {
		return none, dborderowner.ErrDenied
	}
	q := query.Qualification
	scope := query.Create.Target.NamespaceTarget
	var wait time.Time
	if query.Create == (CNPGCreateAuditQuery{}) {
		if cnpgNativeQualificationAuditManager(q) == "" {
			return none, dborderowner.ErrDenied
		}
		scope = q.Target.NamespaceTarget
		wait = q.FinishedAt.Add(cnpgAuditClockSkew)
	} else if q != (CNPGQualificationAuditQuery{}) || !validCNPGNativeCreateAuditQuery(query.Create) {
		return none, dborderowner.ErrDenied
	}
	if !cnpgNativeAuditCoversNamespace(w.epoch.Namespace, scope) {
		return none, dborderowner.ErrDenied
	}
	evidence, raw, err := w.snapshot(ctx, wait)
	if err != nil {
		return none, err
	}
	defer clear(raw)
	evidence.Query = query
	if _, err = CNPGNativeAuditCutProofBody(evidence); err != nil {
		return none, dborderowner.ErrUnavailable
	}
	events, err := cnpgNativeAuditCandidates(ctx, raw, evidence)
	if err != nil || len(events) != 1 {
		return none, dborderowner.ErrUnavailable
	}
	observation := CNPGKindAuditObservation{Cut: evidence, Event: events[0], ConfigurationSHA256: w.epoch.ConfigurationSHA256}
	if !observation.matches() || ctx.Err() != nil {
		clear(events[0])
		return none, dborderowner.ErrUnavailable
	}
	return observation, nil
}

// ReadGuardProbeAudit is local to the independently enrolled capture. The
// writer guard still verifies the exact denial and the unmodified response.
func (w *CNPGKindAuditWindow) ReadGuardProbeAudit(ctx context.Context, q CNPGWriterGuardProbeAuditQuery) (CNPGWriterGuardProbeAuditBatch, error) {
	var none CNPGWriterGuardProbeAuditBatch
	manager := cnpgWriterGuardAuditManager(q)
	if w == nil || manager == "" || w.epoch.APIServer != q.APIServer || !cnpgNativeAuditCoversNamespace(w.epoch.Namespace, q.Target.NamespaceTarget) {
		return none, dborderowner.ErrDenied
	}
	through := q.FinishedAt.Add(cnpgAuditClockSkew)
	from := q.StartedAt.Add(-cnpgAuditClockSkew)
	prefix, raw, err := w.snapshot(ctx, through)
	if err != nil {
		return none, err
	}
	defer clear(raw)
	if prefix.CoveredFrom.After(from) || prefix.CoveredThrough.Before(through) {
		return none, dborderowner.ErrUnavailable
	}
	selector := cnpgNativeAuditSelector{namespace: q.Target.Namespace, auditID: q.AuditID, manager: manager,
		coveredFrom: prefix.CoveredFrom, coveredThrough: prefix.CoveredThrough, windowFrom: from, windowThrough: through}
	events, err := selector.candidates(ctx, raw)
	if err != nil || len(events) != 1 {
		return none, dborderowner.ErrUnavailable
	}
	e := jsonObject(events[0])
	if e["auditID"] != q.AuditID || e["requestURI"] != q.RequestURI {
		return none, dborderowner.ErrUnavailable
	}
	return CNPGWriterGuardProbeAuditBatch{APIServer: q.APIServer, CNPGQualificationAuditBatch: CNPGQualificationAuditBatch{
		Namespace: q.Target.NamespaceTarget, Events: events}}, nil
}

func (w *CNPGKindAuditWindow) Check(ctx context.Context) error {
	if w == nil || ctx == nil {
		return dborderowner.ErrUnavailable
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	_, raw, err := w.inspect(ctx)
	clear(raw)
	return err
}

func (w *CNPGKindAuditWindow) snapshot(ctx context.Context, after time.Time) (CNPGNativeAuditCut, []byte, error) {
	var none CNPGNativeAuditCut
	if ctx == nil || ctx.Err() != nil {
		return none, nil, dborderowner.ErrUnavailable
	}
	if delay := time.Until(after); delay > 0 {
		if delay > 2*cnpgAuditClockSkew {
			return none, nil, dborderowner.ErrUnavailable
		}
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			return none, nil, dborderowner.ErrUnavailable
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	cut, raw, err := w.inspect(ctx)
	if err != nil || len(raw) == 0 || cut.CoveredThrough.Before(after) {
		clear(raw)
		return none, nil, dborderowner.ErrUnavailable
	}
	return cut, raw, nil
}

// Kubernetes v1.37 evaluates the policy before dispatch and increments the
// event counter before calling the blocking log sink. A handler that has
// reached admission must have logged RequestReceived. In-flight requests,
// new requests between reads, and pending writes therefore cannot authorize
// a cut. A simultaneous append is retriable. A changed previously certified
// byte, inode, identity, or process permanently invalidates this window.
func (w *CNPGKindAuditWindow) inspect(ctx context.Context) (CNPGNativeAuditCut, []byte, error) {
	var none CNPGNativeAuditCut
	before, err := w.read(ctx)
	if err != nil || before.Events != 2*(before.Requests+before.MetadataRequests) {
		return none, nil, dborderowner.ErrUnavailable
	}
	through := time.Now().UTC()
	if through.Before(w.through) {
		w.failed.Store(true)
		return none, nil, dborderowner.ErrUnavailable
	}
	raw, err := w.readFile()
	if err != nil {
		return none, nil, err
	}
	defer func() { clear(raw) }()
	after, err := w.read(ctx)
	if err != nil {
		return none, nil, dborderowner.ErrUnavailable
	}
	if !w.currentFile(int64(len(raw))) || before != after || ctx.Err() != nil {
		return none, nil, dborderowner.ErrUnavailable
	}
	// A counter update can precede the final write. Never infer success
	// from a stable size, even when both metric samples already agree.
	if bytes.Count(raw, []byte{'\n'}) != int(after.Events) || len(raw) > 0 && raw[len(raw)-1] != '\n' {
		return none, nil, dborderowner.ErrUnavailable
	}
	ids := make(map[string]struct{}, after.Requests+after.MetadataRequests)
	collectID := func(event cnpgNativeAuditCoverageEvent) bool {
		if event.opening {
			ids[event.id] = struct{}{}
		}
		return true
	}
	if !validateCNPGMixedAuditPairs(ctx, raw, w.epoch.Namespace.Namespace, w.start, through, int(after.Requests), int(after.MetadataRequests), collectID) {
		if ctx.Err() == nil {
			w.failed.Store(true)
		}
		return none, nil, dborderowner.ErrUnavailable
	}
	observed := time.Now().UTC()
	if observed.Before(through) || observed.Sub(through) > cnpgWriterGuardMaxExchange || ctx.Err() != nil {
		return none, nil, dborderowner.ErrUnavailable
	}
	w.digest = sha256.Sum256(raw)
	w.size = len(raw)
	w.through = through
	w.certified, w.certifiedIDs = after, ids
	result := raw
	raw = nil
	return CNPGNativeAuditCut{CoveredFrom: w.start, CoveredThrough: through, ObservedAt: observed, PrefixBytes: w.size, PrefixSHA256: w.digest}, result, nil
}

// IntakeReady tracks local lifetime only. Reading evidence always requires
// two fresh samples irrespective of the last successful readiness check.
func (w *CNPGKindAuditWindow) IntakeReady() bool {
	if w == nil {
		return false
	}
	return w.ready.Load() && !w.failed.Load()
}

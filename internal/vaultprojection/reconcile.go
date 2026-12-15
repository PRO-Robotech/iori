// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

type Config struct {
	InstallationID string
	ProfileDigest  string
	Endpoint       vaultkv.Endpoint
	DatabaseMounts []string
}

// AppliedJournal observes only WAL-confirmed completed projections.
type AppliedJournal interface {
	ReadApplied(context.Context, ProjectionKey) (Revision, error)
}

type readOnlyAppliedJournal interface {
	ReadAppliedWithoutLocalFlush(context.Context, ProjectionKey) (Revision, error)
}

// ApplyJournal confirms a durable fence before performing effects, then
// publishes the new revision only for a successful native read-back.
type ApplyJournal interface {
	AppliedJournal
	Apply(context.Context, ProjectionKey, string, func(context.Context) (string, error)) (Revision, error)
}

// NativePolicy records the exact document and concurrency state read from Vault.
// OpenBao uses version -1 for absence and positive versions for existing
// policies. Vault's unversioned ACL API uses zero.
type NativePolicy struct {
	Name        string
	Document    string
	Found       bool
	Version     int
	CASRequired bool
}

type NativeReader interface {
	VerifyProfile(context.Context) error
	ReadSubject(context.Context, string) (VaultSubject, bool, error)
	ReadPolicy(context.Context, string) (NativePolicy, error)
}

type NativeWriter interface {
	NativeReader
	// WritePolicy returns the state expected after a successful write. The
	// reconciler independently reads it back before using it for another effect.
	WritePolicy(context.Context, NativePolicy, string) (NativePolicy, error)
}

// DesiredSource enumerates the entire managed subject inventory and confirms
// current authorization for each rule. Partial results must return an error.
type DesiredSource interface {
	ReadDesired(context.Context, ProjectionKey) (Desired, error)
}

// Reader verifies the native state bracketed by matching journal observations.
// Its caller independently authorizes the exact candidate on the IAM source.
type Reader struct {
	config  Config
	journal AppliedJournal
	native  NativeReader
}

func NewReader(config Config, journal AppliedJournal, native NativeReader) (*Reader, error) {
	profile := ProjectionKey{InstallationID: config.InstallationID, ProfileDigest: config.ProfileDigest, SubjectID: "user:config"}
	if !profile.Valid() || config.Endpoint.AuthMode != vaultkv.AuthProtectedOAuth || config.Endpoint.Validate() != nil ||
		!workloaddelivery.ValidDatabaseMounts(config.Endpoint, config.DatabaseMounts) || journal == nil || native == nil {
		return nil, ErrProjectionUnavailable
	}
	config.DatabaseMounts = slices.Clone(config.DatabaseMounts)
	return &Reader{config: config, journal: journal, native: native}, nil
}

func (r *Reader) ReadVerified(ctx context.Context, key ProjectionKey, required []vaultgrant.ACLProfile) (Revision, error) {
	if !r.accepts(ctx, key) {
		return Revision{}, ErrProjectionUnavailable
	}
	before, err := r.journal.ReadApplied(ctx, key)
	if err != nil {
		return Revision{}, err
	}
	return r.readVerifiedFromApplied(ctx, key, required, before)
}

type appliedHeadResult struct {
	revision Revision
	err      error
}

type appliedHeadPrefetch struct {
	journal AppliedJournal
	key     ProjectionKey
	cancel  context.CancelFunc
	result  chan appliedHeadResult
}

// prefetchAppliedHead starts a non-flushing sample for this key and request.
// The caller must stop it on every exit and wait for live authorization before
// reading the native ACL or falling back to the standard journal read.
func (r *Reader) prefetchAppliedHead(ctx context.Context, key ProjectionKey) appliedHeadPrefetch {
	prefetch := appliedHeadPrefetch{journal: r.journal, key: key}
	if journal, ok := r.journal.(readOnlyAppliedJournal); ok {
		readCtx, cancel := context.WithCancel(ctx)
		result := make(chan appliedHeadResult, 1)
		prefetch.cancel, prefetch.result = cancel, result
		go func() {
			head, err := journal.ReadAppliedWithoutLocalFlush(readCtx, key)
			result <- appliedHeadResult{revision: head, err: err}
		}()
	}
	return prefetch
}

func (p *appliedHeadPrefetch) stop() {
	if p.result != nil {
		p.cancel()
		<-p.result
		p.result = nil
	}
}

func (p *appliedHeadPrefetch) readAuthorized(ctx context.Context) (Revision, error) {
	defer p.stop()
	if ctx.Err() != nil {
		return Revision{}, ErrProjectionUnavailable
	}
	if p.result != nil {
		select {
		case head := <-p.result:
			p.cancel()
			p.result = nil
			if head.err == nil {
				return head.revision, nil
			}
		default:
			// The authorized read can advance a flush boundary the passive
			// read is waiting on. Start it before joining the canceled read.
			p.cancel()
		}
	}
	return p.journal.ReadApplied(ctx, p.key)
}

// readVerifiedFromApplied still brackets the native policy with two exact
// journal observations. Callers must supply the first head for this same key
// and request before reading any native material.
func (r *Reader) readVerifiedFromApplied(ctx context.Context, key ProjectionKey, required []vaultgrant.ACLProfile, before Revision) (Revision, error) {
	if ctx.Err() != nil {
		return Revision{}, ErrProjectionUnavailable
	}
	acl, actual, err := r.readNative(ctx, key, "", nil)
	if err != nil {
		return Revision{}, err
	}
	if before.Number < 1 || before.Digest != actual.digest {
		return Revision{}, ErrProjectionNotReady
	}
	for _, rule := range required {
		if !slices.Contains(acl.Paths[rule.Path].Capabilities, rule.Capability) {
			return Revision{}, ErrProjectionNotReady
		}
	}
	after, err := r.journal.ReadApplied(ctx, key)
	if err != nil {
		return Revision{}, err
	}
	if after != before || ctx.Err() != nil {
		return Revision{}, ErrProjectionUnavailable
	}
	return after, nil
}

func (r *Reader) ReadAppliedCandidate(ctx context.Context, installation, profile, subject string, acl vaultgrant.ACLProfile) (vaultgrant.AppliedProjection, error) {
	key := ProjectionKey{InstallationID: installation, ProfileDigest: profile, SubjectID: subject}
	revision, err := r.ReadVerified(ctx, key, []vaultgrant.ACLProfile{acl})
	if err != nil {
		return vaultgrant.AppliedProjection{}, err
	}
	return vaultgrant.AppliedProjection{Revision: strconv.FormatInt(revision.Number, 10), Digest: revision.Digest}, nil
}

// ConfirmAppliedCandidate excludes a change or a pending update during the
// proof owner's final IAM recheck. Logical revisions cannot come back once a
// writer has crossed its durable pending fence.
func (r *Reader) ConfirmAppliedCandidate(ctx context.Context, installation, profile, subject string, expected vaultgrant.AppliedProjection) error {
	key := ProjectionKey{InstallationID: installation, ProfileDigest: profile, SubjectID: subject}
	if !r.accepts(ctx, key) || !expected.Valid() {
		return ErrProjectionUnavailable
	}
	current, err := r.journal.ReadApplied(ctx, key)
	if err != nil {
		return err
	}
	if strconv.FormatInt(current.Number, 10) != expected.Revision || current.Digest != expected.Digest || ctx.Err() != nil {
		return ErrProjectionNotReady
	}
	return nil
}

func (r *Reader) accepts(ctx context.Context, key ProjectionKey) bool {
	return r != nil && ctx != nil && ctx.Err() == nil && key.Valid() &&
		key.InstallationID == r.config.InstallationID && key.ProfileDigest == r.config.ProfileDigest
}

func (r *Reader) readNative(ctx context.Context, key ProjectionKey, entityID string, expected *NativePolicy) (aclPolicy, compiledProjection, error) {
	subject, err := r.readSubject(ctx, key, entityID)
	if err != nil {
		return aclPolicy{}, compiledProjection{}, err
	}
	policy, err := r.native.ReadPolicy(ctx, PolicyName(key))
	if err != nil || ctx.Err() != nil {
		return aclPolicy{}, compiledProjection{}, ErrProjectionUnavailable
	}
	if !policy.Found || (policy.Version > 0 && !policy.CASRequired) ||
		(expected != nil && expected.Version != 0 && policy != *expected) {
		return aclPolicy{}, compiledProjection{}, ErrProjectionNotReady
	}
	acl, ok := decodeNativePolicy(policy.Document, r.config.Endpoint.KVMount, r.config.DatabaseMounts...)
	if !ok {
		return aclPolicy{}, compiledProjection{}, ErrProjectionNotReady
	}
	compiled, ok := encodeProjection(key, subject.EntityID, acl)
	if !ok {
		return aclPolicy{}, compiledProjection{}, ErrProjectionUnavailable
	}
	return acl, compiled, nil
}

func (r *Reader) readSubject(ctx context.Context, key ProjectionKey, entityID string) (VaultSubject, error) {
	if r.native.VerifyProfile(ctx) != nil {
		return VaultSubject{}, ErrProjectionUnavailable
	}
	subject, found, err := r.native.ReadSubject(ctx, key.SubjectID)
	if err != nil || ctx.Err() != nil {
		return VaultSubject{}, ErrProjectionUnavailable
	}
	if !found || subject.EntityID == "" || (entityID != "" && entityID != subject.EntityID) ||
		!slices.Equal(subject.EffectivePolicies, []string{PolicyName(key)}) {
		return VaultSubject{}, ErrProjectionNotReady
	}
	return subject, nil
}

// Reconciler changes only the installed subject's managed policy. It is
// invoked by the external owner. Iori request handlers only read projections.
type Reconciler struct {
	reader  *Reader
	journal ApplyJournal
	native  NativeWriter
	source  DesiredSource
}

func NewReconciler(config Config, journal ApplyJournal, native NativeWriter, source DesiredSource) (*Reconciler, error) {
	reader, err := NewReader(config, journal, native)
	if err != nil || source == nil {
		return nil, ErrProjectionUnavailable
	}
	return &Reconciler{reader: reader, journal: journal, native: native, source: source}, nil
}

// ReconcileCatalog completes one pass over the installed catalog. An explicit
// closed inventory still requires a fresh read of the pinned native profile.
func (s *Reconciler) ReconcileCatalog(ctx context.Context, catalog *CatalogSource) error {
	if s == nil || catalog == nil || catalog.authority == nil || ctx == nil {
		return ErrProjectionUnavailable
	}
	keys := catalog.Keys()
	if len(keys) == 0 {
		if s.source != catalog {
			return ErrProjectionUnavailable
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := s.native.VerifyProfile(ctx); err != nil {
			return err
		}
		return ctx.Err()
	}
	var failures []error
	for _, key := range keys {
		if ctx.Err() != nil {
			break
		}
		if _, err := s.Reconcile(ctx, key); err != nil {
			failures = append(failures, fmt.Errorf("Vault projection for %s: %w", key.SubjectID, err))
		}
	}
	return errors.Join(append(failures, ctx.Err())...)
}

func (s *Reconciler) Reconcile(ctx context.Context, key ProjectionKey) (Revision, error) {
	if s == nil || !s.reader.accepts(ctx, key) {
		return Revision{}, ErrProjectionUnavailable
	}
	desired, initial, err := s.compileDesired(ctx, key)
	if err != nil {
		return Revision{}, err
	}
	// A healthy unchanged policy keeps its revision so that a concurrent
	// admission can still verify two identical observations of that revision.
	applied, err := s.reader.ReadVerified(ctx, key, nil)
	if err == nil && applied.Digest == initial.digest {
		return applied, nil
	}
	if err != nil && !errors.Is(err, ErrProjectionNotReady) {
		return Revision{}, err
	}
	return s.journal.Apply(ctx, key, initial.digest, func(ctx context.Context) (string, error) {
		_, current, err := s.compileDesired(ctx, key)
		if err != nil || current != initial {
			return "", ErrProjectionUnchanged
		}
		if _, err := s.reader.readSubject(ctx, key, desired.EntityID); err != nil {
			return "", ErrProjectionUnchanged
		}
		actual, err := s.native.ReadPolicy(ctx, PolicyName(key))
		if err != nil || ctx.Err() != nil {
			return "", ErrProjectionUnchanged
		}
		expected, changed, err := s.applyPolicy(ctx, actual, initial.policy)
		if err != nil {
			if errors.Is(err, ErrProjectionSettledWithoutProof) {
				return "", err
			}
			if errors.Is(err, errVaultMetadataScope) {
				// These inputs failed local validation before a request was sent.
				if changed {
					return "", ErrProjectionSettledWithoutProof
				}
				return "", ErrProjectionUnchanged
			}
			// A write may have reached Vault. The journal retains the fence.
			return "", ErrProjectionUnavailable
		}
		_, compared, readErr := s.reader.readNative(ctx, key, desired.EntityID, &expected)
		_, newest, sourceErr := s.compileDesired(ctx, key)
		if readErr != nil || sourceErr != nil || compared != initial || newest != initial || ctx.Err() != nil {
			if changed {
				return "", ErrProjectionSettledWithoutProof
			}
			return "", ErrProjectionUnchanged
		}
		return compared.digest, nil
	})
}

func (s *Reconciler) compileDesired(ctx context.Context, key ProjectionKey) (Desired, compiledProjection, error) {
	desired, err := s.source.ReadDesired(ctx, key)
	if err != nil || desired.Key != key || ctx.Err() != nil {
		return Desired{}, compiledProjection{}, ErrProjectionUnavailable
	}
	config := s.reader.config
	compiled, ok := compileProjection(desired, config.Endpoint.KVMount, config.DatabaseMounts...)
	if !ok {
		return Desired{}, compiledProjection{}, ErrProjectionUnavailable
	}
	return desired, compiled, nil
}

func (s *Reconciler) applyPolicy(ctx context.Context, actual NativePolicy, desired string) (NativePolicy, bool, error) {
	if actual.Found && actual.Document == desired && (actual.Version == 0 || actual.CASRequired) {
		return actual, false, nil
	}
	removed := false
	if actual.Found {
		config := s.reader.config
		nativeACL, verified := decodeNativePolicy(actual.Document, config.Endpoint.KVMount, config.DatabaseMounts...)
		desiredACL, _ := decodeNativePolicy(desired, config.Endpoint.KVMount, config.DatabaseMounts...)
		prior, _ := canonicalPolicy(nativeACL)
		intersection, err := canonicalPolicy(commonPolicy(nativeACL, desiredACL))
		if err != nil {
			return NativePolicy{}, false, errVaultMetadataScope
		}
		// Remove obsolete rules first. For an unrecognized native policy, no
		// retained rule has been proven, so the intersection is empty.
		if !verified || (intersection != prior && intersection != desired) {
			narrowed, err := s.native.WritePolicy(ctx, actual, intersection)
			if err != nil {
				return NativePolicy{}, false, err
			}
			if intersection == desired {
				return narrowed, true, nil
			}
			if narrowed.Version != 0 {
				observed, err := s.native.ReadPolicy(ctx, narrowed.Name)
				if err != nil || observed != narrowed || ctx.Err() != nil {
					return NativePolicy{}, true, ErrProjectionSettledWithoutProof
				}
			}
			actual = narrowed
			removed = true
		}
	}
	applied, err := s.native.WritePolicy(ctx, actual, desired)
	if err != nil {
		return NativePolicy{}, removed, err
	}
	return applied, true, nil
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/PRO-Robotech/iori/internal/guardtiming"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

var errRequiredACLCapabilityMissing = fmt.Errorf("Vault ACL projection lacks the required capability: %w", ErrProjectionNotReady)

const compiledProjectionChanged = "compiled_projection_changed"

type Config struct {
	InstallationID  string
	ProfileDigest   string
	Endpoint        vaultkv.Endpoint
	DatabaseMounts  []string
	WorkloadClients map[string]string
	HumanPolicies   bool
	// RetiredWorkloadClients pins the earlier SOC IDs for each workload subject.
	RetiredWorkloadClients map[string][]string
}

// AppliedJournal observes only WAL-confirmed completed projections.
type AppliedJournal interface {
	ReadApplied(context.Context, ProjectionKey) (Revision, error)
}

type readOnlyAppliedJournal interface {
	ReadAppliedWithoutLocalFlush(context.Context, ProjectionKey) (Revision, error)
}

// ApplyJournal runs a read-only check under a replaceable reservation.
// It confirms the exclusive start before invoking the mutation and publishes
// the new revision only for a successful native read-back.
// It returns an exact settlement sentinel only after confirming a disabled revision.
type ApplyJournal interface {
	AppliedJournal
	Apply(context.Context, ProjectionKey, string, func(context.Context) bool, func(context.Context) (string, error)) (Revision, error)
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

type nativeWorkloadProfile interface {
	VerifyWorkloadProfile(context.Context) error
}

type nativeHumanProjection interface {
	VerifyHumanProjectionIdentity(context.Context, string) error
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
	config     Config
	journal    AppliedJournal
	native     NativeReader
	observeACL func(context.Context, ProofCheck) (ProofVerdict, error)
}

func NewReader(config Config, journal AppliedJournal, native NativeReader) (*Reader, error) {
	if journal == nil || native == nil || !validProjectionConfig(config) {
		return nil, ErrProjectionUnavailable
	}
	if _, ok := native.(nativeWorkloadProfile); !ok && len(config.WorkloadClients) != 0 {
		return nil, ErrProjectionUnavailable
	}
	if _, ok := native.(nativeHumanProjection); !ok && config.HumanPolicies {
		return nil, ErrProjectionUnavailable
	}
	return &Reader{config: cloneProjectionConfig(config), journal: journal, native: native}, nil
}

func validProjectionConfig(config Config) bool {
	profile := ProjectionKey{InstallationID: config.InstallationID, ProfileDigest: config.ProfileDigest, SubjectID: "user:config"}
	return profile.Valid() && config.Endpoint.AuthMode == vaultkv.AuthProtectedOAuth && config.Endpoint.Validate() == nil &&
		workloaddelivery.ValidDatabaseMounts(config.Endpoint, config.DatabaseMounts) &&
		validWorkloadClients(config.WorkloadClients) && validRetiredWorkloadClients(config.WorkloadClients, config.RetiredWorkloadClients)
}

func cloneProjectionConfig(config Config) Config {
	config.DatabaseMounts = slices.Clone(config.DatabaseMounts)
	config.WorkloadClients = maps.Clone(config.WorkloadClients)
	config.RetiredWorkloadClients = maps.Clone(config.RetiredWorkloadClients)
	for subject, clients := range config.RetiredWorkloadClients {
		config.RetiredWorkloadClients[subject] = slices.Clone(clients)
	}
	return config
}

func (r *Reader) ReadVerified(ctx context.Context, key ProjectionKey, required []vaultgrant.ACLProfile) (Revision, error) {
	if !r.accepts(ctx, key) {
		return Revision{}, ErrProjectionUnavailable
	}
	before, err := r.journal.ReadApplied(ctx, key)
	if err != nil {
		return Revision{}, fmt.Errorf("step=read_opening_head: %w", err)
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
	return p.readAuthorizedForDigest(ctx, "")
}

// readAuthorizedForDigest replaces a confirmed passive head whose digest is
// already known to differ from the current inventory. The standard read then
// provides the opening head for the same proof.
func (p *appliedHeadPrefetch) readAuthorizedForDigest(ctx context.Context, expectedDigest string) (Revision, error) {
	defer p.stop()
	if ctx.Err() == nil && p.result != nil {
		select {
		case head := <-p.result:
			p.cancel()
			p.result = nil
			if head.err == nil {
				stale := expectedDigest != "" && head.revision.Digest != expectedDigest &&
					head.revision.Number > 0 && journalDigestPattern.MatchString(head.revision.Digest)
				if !stale {
					return head.revision, nil
				}
			}
		default:
			// The authorized read can advance a flush boundary the passive
			// read is waiting on. Start it before joining the canceled read.
			p.cancel()
		}
	}
	if ctx.Err() != nil {
		guardtiming.RecordOwnerACLReason(ctx, guardtiming.OwnerACLRequestEnded)
		return Revision{}, ErrProjectionUnavailable
	}
	return p.journal.ReadApplied(ctx, p.key)
}

// readVerifiedFromApplied still brackets the native policy with two exact
// journal observations. Callers must supply the first head for this same key
// and request before reading any native material.
func (r *Reader) readVerifiedFromApplied(ctx context.Context, key ProjectionKey, required []vaultgrant.ACLProfile, before Revision) (Revision, error) {
	if err := r.verifyNativeACL(ctx, key, required, before); err != nil {
		return Revision{}, err
	}
	return r.confirmVerifiedApplied(ctx, key, before)
}

func (r *Reader) confirmVerifiedApplied(ctx context.Context, key ProjectionKey, before Revision) (Revision, error) {
	after, err := r.journal.ReadApplied(ctx, key)
	if err != nil {
		return Revision{}, fmt.Errorf("step=read_closing_head: %w", err)
	}
	if after != before || ctx.Err() != nil {
		return Revision{}, fmt.Errorf("step=confirm_head: %w", ErrProjectionUnavailable)
	}
	return after, nil
}

func (r *Reader) verifyNativeACL(ctx context.Context, key ProjectionKey, required []vaultgrant.ACLProfile, before Revision) error {
	if ctx.Err() != nil {
		guardtiming.RecordOwnerACLReason(ctx, guardtiming.OwnerACLRequestEnded)
		return ErrProjectionUnavailable
	}
	if r.observeACL != nil {
		return r.verifyControllerACL(ctx, ProofCheck{Key: key, ClientID: r.config.WorkloadClients[key.SubjectID], Required: required, Before: before})
	}
	return r.verifyLocalACL(ctx, key, required, before)
}

func (r *Reader) verifyLocalACL(ctx context.Context, key ProjectionKey, required []vaultgrant.ACLProfile, before Revision) error {
	acl, actual, err := r.readNative(ctx, key, "", nil)
	if err != nil {
		return fmt.Errorf("step=verify_native: %w", err)
	}
	if before.Number < 1 {
		guardtiming.RecordOwnerACLReason(ctx, guardtiming.OwnerACLHeadNotApplied)
		return ErrProjectionNotReady
	}
	if before.Digest != actual.digest {
		guardtiming.RecordOwnerACLReason(ctx, guardtiming.OwnerACLDigestMismatch)
		return ErrProjectionNotReady
	}
	for _, rule := range required {
		if !slices.Contains(acl.Paths[rule.Path].Capabilities, rule.Capability) {
			guardtiming.RecordOwnerACLReason(ctx, guardtiming.OwnerACLCapabilityMissing)
			return errRequiredACLCapabilityMissing
		}
	}
	return nil
}

func (r *Reader) ReadAppliedCandidate(ctx context.Context, installation, profile, subject string, acl vaultgrant.ACLProfile) (vaultgrant.AppliedProjection, error) {
	key := ProjectionKey{InstallationID: installation, ProfileDigest: profile, SubjectID: subject}
	revision, err := r.ReadVerified(ctx, key, []vaultgrant.ACLProfile{acl})
	if err != nil {
		return vaultgrant.AppliedProjection{}, err
	}
	return vaultgrant.AppliedProjection{Revision: strconv.FormatInt(revision.Number, 10), Digest: revision.Digest}, nil
}

// ObserveProtectedAppliedCandidate overlaps the opening WAL observation with
// live authorization. The caller must confirm the same revision and digest
// after the fresh IAM check. An intervening pending or disabled head cannot
// return to the opening revision.
func (r *Reader) ObserveProtectedAppliedCandidate(ctx context.Context, installation, profile, subject string, authorize func() (vaultgrant.ACLProfile, bool)) (vaultgrant.AppliedProjection, error) {
	key := ProjectionKey{InstallationID: installation, ProfileDigest: profile, SubjectID: subject}
	if !r.accepts(ctx, key) || authorize == nil {
		return vaultgrant.AppliedProjection{}, ErrProjectionUnavailable
	}
	prefetched := r.prefetchAppliedHead(ctx, key)
	defer prefetched.stop()
	acl, allowed := authorize()
	if !allowed {
		return vaultgrant.AppliedProjection{}, ErrProjectionUnavailable
	}
	before, err := prefetched.readAuthorized(ctx)
	if err != nil {
		reason := guardtiming.OwnerACLJournalUnavailable
		if errors.Is(err, ErrProjectionNotReady) || errors.Is(err, ErrProjectionPending) {
			reason = guardtiming.OwnerACLHeadNotApplied
		}
		guardtiming.RecordOwnerACLReason(ctx, reason)
		if r.humanPolicy(key) && errors.Is(err, ErrProjectionPending) && ctx.Err() == nil {
			return vaultgrant.AppliedProjection{}, errors.Join(err, vaultkv.ErrConfigACLNotApplied)
		}
		return vaultgrant.AppliedProjection{}, fmt.Errorf("step=read_opening_head: %w", err)
	}
	if err := r.verifyNativeACL(ctx, key, []vaultgrant.ACLProfile{acl}, before); err != nil {
		if r.humanPolicy(key) && err == errRequiredACLCapabilityMissing && ctx.Err() == nil {
			return vaultgrant.AppliedProjection{}, errors.Join(err, vaultkv.ErrConfigACLNotApplied)
		}
		return vaultgrant.AppliedProjection{}, err
	}
	return vaultgrant.AppliedProjection{Revision: strconv.FormatInt(before.Number, 10), Digest: before.Digest}, nil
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
	entity, err := r.verifyIdentity(ctx, key, entityID)
	if err != nil {
		guardtiming.RecordOwnerACLReason(ctx, guardtiming.OwnerACLIdentityCheckFailed)
		return aclPolicy{}, compiledProjection{}, err
	}
	name := r.policyName(key)
	policy, err := r.native.ReadPolicy(ctx, name)
	if err != nil || ctx.Err() != nil {
		reason := guardtiming.OwnerACLPolicyReadFailed
		if err == nil {
			reason = guardtiming.OwnerACLRequestEnded
		}
		guardtiming.RecordOwnerACLReason(ctx, reason)
		return aclPolicy{}, compiledProjection{}, ErrProjectionUnavailable
	}
	clientID := r.config.WorkloadClients[key.SubjectID]
	human := r.humanPolicy(key)
	if !policy.Found || (policy.Version > 0 && !policy.CASRequired) ||
		((clientID != "" || human) && (policy.Version <= 0 || policy.Name != name)) ||
		(expected != nil && expected.Version != 0 && policy != *expected) {
		guardtiming.RecordOwnerACLReason(ctx, guardtiming.OwnerACLPolicyInvalid)
		return aclPolicy{}, compiledProjection{}, ErrProjectionNotReady
	}
	acl, ok := decodeNativePolicy(policy.Document, r.config.Endpoint.KVMount, r.config.DatabaseMounts...)
	if !ok || (clientID != "" && !workloadReadOnlyACL(r.config.Endpoint.KVMount, acl)) {
		guardtiming.RecordOwnerACLReason(ctx, guardtiming.OwnerACLPolicyInvalid)
		return aclPolicy{}, compiledProjection{}, ErrProjectionNotReady
	}
	compiled, ok := encodeProjection(key, entity, clientID, human, acl)
	if !ok {
		guardtiming.RecordOwnerACLReason(ctx, guardtiming.OwnerACLPolicyInvalid)
		return aclPolicy{}, compiledProjection{}, ErrProjectionUnavailable
	}
	return acl, compiled, nil
}

func (r *Reader) policyName(key ProjectionKey) string {
	if clientID := r.config.WorkloadClients[key.SubjectID]; clientID != "" {
		return workloadPolicyName(clientID)
	}
	if r.humanPolicy(key) {
		return OpenBaoHumanPolicyName(key.InstallationID, key.SubjectID)
	}
	return PolicyName(key)
}

func (r *Reader) humanPolicy(key ProjectionKey) bool {
	return r.config.HumanPolicies && OpenBaoHumanPolicyName(key.InstallationID, key.SubjectID) != ""
}

func (r *Reader) verifyIdentity(ctx context.Context, key ProjectionKey, entityID string) (string, error) {
	if r.config.WorkloadClients[key.SubjectID] != "" {
		native, ok := r.native.(nativeWorkloadProfile)
		if !ok || entityID != "" || native.VerifyWorkloadProfile(ctx) != nil || ctx.Err() != nil {
			return "", ErrProjectionUnavailable
		}
		return "", nil
	}
	if r.humanPolicy(key) {
		native, ok := r.native.(nativeHumanProjection)
		if !ok || entityID != "" {
			return "", ErrProjectionUnavailable
		}
		if err := native.VerifyHumanProjectionIdentity(ctx, key.SubjectID); err != nil || ctx.Err() != nil {
			switch {
			case errors.Is(err, errVaultMetadataDrift):
				guardtiming.RecordOwnerACLReason(ctx, guardtiming.OwnerACLIdentityMismatch)
			case err == nil:
				guardtiming.RecordOwnerACLReason(ctx, guardtiming.OwnerACLRequestEnded)
			}
			return "", ErrProjectionUnavailable
		}
		return "", nil
	}
	subject, err := r.readSubject(ctx, key, entityID)
	return subject.EntityID, err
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
	for subject := range s.reader.config.WorkloadClients {
		key := ProjectionKey{InstallationID: s.reader.config.InstallationID, ProfileDigest: s.reader.config.ProfileDigest, SubjectID: subject}
		if slices.Contains(keys, key) {
			return ErrProjectionUnavailable
		}
		keys = append(keys, key)
	}
	if len(s.reader.config.WorkloadClients) != 0 {
		slices.SortFunc(keys, func(a, b ProjectionKey) int { return strings.Compare(a.SubjectID, b.SubjectID) })
	}
	catalog.orderChangedHumanSubjects(keys)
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
	type deferredReconcile struct {
		key          ProjectionKey
		failureIndex int
	}
	dynamicHuman := s.source == catalog && catalog.humanVaultClient != ""
	var deferred []deferredReconcile
	var failures []error
	var hardFailure bool
	for _, key := range keys {
		if ctx.Err() != nil {
			break
		}
		result, err := s.reconcile(ctx, key)
		if err == nil {
			continue
		}
		if dynamicHuman && s.reader.humanPolicy(key) && result.resample {
			deferred = append(deferred, deferredReconcile{key: key, failureIndex: len(failures)})
		} else if !result.subjectConflict {
			hardFailure = true
		}
		failures = append(failures, catalogReconcileFailure(key, err))
	}
	// A pending attempt fences one subject. It must not delay another
	// subject's resample after the full first pass.
	for _, next := range deferred {
		if hardFailure || ctx.Err() != nil {
			break
		}
		result, err := s.reconcile(ctx, next.key)
		failures[next.failureIndex] = catalogReconcileFailure(next.key, err)
		hardFailure = err != nil && !result.resample && !result.subjectConflict
	}
	return errors.Join(append(failures, ctx.Err())...)
}

func catalogReconcileFailure(key ProjectionKey, err error) error {
	if err == nil {
		return nil
	}
	kind := "service_account"
	if strings.HasPrefix(key.SubjectID, "user:") {
		kind = "user"
	}
	return fmt.Errorf("subject_kind=%s: %w", kind, err)
}

type reconcileResult struct {
	revision Revision
	// resample marks a confirmed input change before any Vault mutation.
	resample bool
	// A competing attempt affects only this subject. Unknown failures are global.
	subjectConflict bool
}

func (s *Reconciler) Reconcile(ctx context.Context, key ProjectionKey) (Revision, error) {
	result, err := s.reconcile(ctx, key)
	return result.revision, err
}

func (s *Reconciler) reconcile(ctx context.Context, key ProjectionKey) (_ reconcileResult, err error) {
	if s == nil || !s.reader.accepts(ctx, key) {
		return reconcileResult{}, ErrProjectionUnavailable
	}
	stage := "read_desired"
	var reason string
	defer func() {
		if err == nil {
			return
		}
		if reason != "" {
			err = fmt.Errorf("stage=%s reason=%s: %w", stage, reason, err)
			return
		}
		err = fmt.Errorf("stage=%s: %w", stage, err)
	}()
	desired, initial, err := s.compileDesired(ctx, key)
	if err != nil {
		change, _ := err.(catalogChange)
		reason = string(change)
		return reconcileResult{resample: change == pendingCandidatesChanged}, err
	}
	// A healthy unchanged policy keeps its revision so that a concurrent
	// admission can still verify two identical observations of that revision.
	retired := s.reader.config.RetiredWorkloadClients[key.SubjectID]
	stage = "verify_current_projection"
	applied, err := s.reader.ReadVerified(ctx, key, nil)
	if err == nil && applied.Digest == initial.digest {
		if len(retired) == 0 {
			return reconcileResult{revision: applied}, nil
		}
		stage = "verify_retired_policies"
		cleared, err := s.retiredWorkloadPoliciesEmpty(ctx, retired)
		if err != nil {
			return reconcileResult{}, err
		}
		if cleared {
			stage = "recheck_desired"
			_, fresh, err := s.compileDesired(ctx, key)
			if err != nil || fresh != initial {
				return reconcileResult{}, ErrProjectionUnavailable
			}
			stage = "confirm_unchanged_head"
			latest, err := s.journal.ReadApplied(ctx, key)
			if err != nil || latest != applied || ctx.Err() != nil {
				return reconcileResult{}, ErrProjectionUnavailable
			}
			return reconcileResult{revision: applied}, nil
		}
	}
	if err != nil && !errors.Is(err, ErrProjectionNotReady) {
		return reconcileResult{}, err
	}
	stage = "confirm_pending_fence"
	recheckFencedDesired := func(ctx context.Context) (matches, compiledChanged bool) {
		stage = "recheck_fenced_desired"
		_, current, err := s.compileDesired(ctx, key)
		if err != nil {
			change, _ := err.(catalogChange)
			reason = string(change)
			return false, false
		}
		if current != initial {
			reason = compiledProjectionChanged
			return false, true
		}
		return true, false
	}
	var changedBeforeEffects bool
	check := func(ctx context.Context) bool {
		matches, compiledChanged := recheckFencedDesired(ctx)
		changedBeforeEffects = compiledChanged
		if !matches {
			return false
		}
		stage = "verify_fenced_identity"
		if _, err := s.reader.verifyIdentity(ctx, key, desired.EntityID); err != nil {
			return false
		}
		stage = "confirm_projection_start"
		return true
	}
	revision, err := s.journal.Apply(ctx, key, initial.digest, check, func(ctx context.Context) (string, error) {
		// Authorization or the native identity can change while the API
		// waits for WAL confirmation of the exclusive start.
		if !check(ctx) {
			return "", ErrProjectionUnchanged
		}
		stage = "clear_retired_policies"
		retiredChanged, err := s.clearRetiredWorkloadPolicies(ctx, retired)
		if err != nil {
			return "", err
		}
		if len(retired) != 0 {
			if matches, _ := recheckFencedDesired(ctx); !matches {
				return "", settledProjectionFailure(retiredChanged)
			}
			stage = "verify_fenced_identity"
			if _, err := s.reader.verifyIdentity(ctx, key, desired.EntityID); err != nil {
				return "", settledProjectionFailure(retiredChanged)
			}
		}
		stage = "read_policy_before_write"
		actual, err := s.native.ReadPolicy(ctx, s.reader.policyName(key))
		if err != nil || ctx.Err() != nil {
			return "", settledProjectionFailure(retiredChanged)
		}
		stage = "write_policy"
		expected, changed, err := s.applyPolicy(ctx, actual, initial.policy)
		if err != nil {
			if errors.Is(err, ErrProjectionSettledWithoutProof) {
				stage = "verify_narrowed_policy"
				return "", err
			}
			if errors.Is(err, errVaultMetadataScope) {
				// These inputs failed local validation before a request was sent.
				return "", settledProjectionFailure(retiredChanged || changed)
			}
			// A write may have reached Vault. The journal retains the fence.
			return "", ErrProjectionUnavailable
		}
		stage = "verify_written_policy"
		_, compared, err := s.reader.readNative(ctx, key, desired.EntityID, &expected)
		if err != nil || compared != initial {
			return "", settledProjectionFailure(retiredChanged || changed)
		}
		stage = "recheck_desired_before_publish"
		_, newest, err := s.compileDesired(ctx, key)
		if err != nil || newest != initial || ctx.Err() != nil {
			return "", settledProjectionFailure(retiredChanged || changed)
		}
		stage = "publish_applied_revision"
		return compared.digest, nil
	})
	// Report the reason only once the journal confirms the settlement.
	if err != ErrProjectionUnchanged && err != ErrProjectionSettledWithoutProof {
		reason = ""
	}
	return reconcileResult{
		revision:        revision,
		resample:        changedBeforeEffects && err == ErrProjectionUnchanged,
		subjectConflict: err == ErrProjectionPending || err == errReservationConflict,
	}, err
}

func (s *Reconciler) compileDesired(ctx context.Context, key ProjectionKey) (Desired, compiledProjection, error) {
	desired, err := s.source.ReadDesired(ctx, key)
	if err != nil || desired.Key != key || desired.WorkloadClientID != s.reader.config.WorkloadClients[key.SubjectID] ||
		desired.HumanPolicy != s.reader.humanPolicy(key) ||
		!slices.Equal(desired.RetiredWorkloadClientIDs, s.reader.config.RetiredWorkloadClients[key.SubjectID]) || ctx.Err() != nil {
		return Desired{}, compiledProjection{}, desiredUnavailable(err)
	}
	config := s.reader.config
	compiled, ok := compileProjection(desired, config.Endpoint.KVMount, config.DatabaseMounts...)
	if !ok {
		return Desired{}, compiledProjection{}, ErrProjectionUnavailable
	}
	return desired, compiled, nil
}

func settledProjectionFailure(changed bool) error {
	if changed {
		return ErrProjectionSettledWithoutProof
	}
	return ErrProjectionUnchanged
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

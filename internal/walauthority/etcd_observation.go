// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/google/uuid"
	"go.etcd.io/etcd/api/v3/etcdserverpb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const (
	observationWindow = 3 * time.Second
	observationLease  = 4
	// MaxObservationSlots bounds concurrent openings per quota partition.
	MaxObservationSlots = 8
	// MaxObservationSteps bounds the number of claims in a single observation.
	MaxObservationSteps = 48
)

var (
	ErrObservationInvalid     = errors.New("invalid workload observation")
	ErrObservationConflict    = errors.New("workload observation no longer available")
	ErrObservationUnavailable = errors.New("workload observation quorum unavailable")
)

// ObservationOpening is input checked by the observation service. The scope
// digest binds the installed step graph and authenticated target. Partition
// is the digest of the ordinary request-quota scope within this installation.
type ObservationOpening struct {
	Partition   [sha256.Size]byte
	ScopeDigest [sha256.Size]byte
	Slot        uint8
	Steps       uint16
	Deadline    time.Time
}

type ObservationWindow struct {
	ObservationOpening
	ID                uuid.UUID
	Authority         [sha256.Size]byte
	AdmissionRevision uint64
	LeaseID           int64
}

// ObservationEpoch is a live sample of the pinned WAL admission. The service
// takes it before authorizing the target, then Begin compares the same sample.
type ObservationEpoch struct {
	authority [sha256.Size]byte
	revision  uint64
}

// ObservationClaim is returned only after a positive quorum reply. The reader
// must wait for that reply before doing I/O. ClaimedAt bounds the opening of
// the CAS request and the nonce binds the receipt to its successful claim.
type ObservationClaim struct {
	Step      uint16
	Nonce     uuid.UUID
	Binding   [sha256.Size]byte
	ClaimedAt time.Time
}

// EtcdObservationJournal needs a dedicated writer for a disjoint installation
// prefix and read access to the exact WAL key. The deployment grants the etcd
// privileges. After an ambiguous write, the service opens a fresh observation.
type EtcdObservationJournal struct {
	reader    *EtcdAdmissionReader
	prefix    string
	authority [sha256.Size]byte
	slots     uint8
	now       func() time.Time

	admission func(context.Context) (Admission, error)
	grant     func(context.Context) (int64, error)
	revoke    func(context.Context, int64)
	txn       func(context.Context, *etcdserverpb.TxnRequest, uint64) (bool, error)
}

func NewEtcdObservationJournal(config EtcdConfig, prefix string, slots uint8) (*EtcdObservationJournal, error) {
	if !validEtcdKey(prefix) || len(prefix)+202 > maxEtcdKeyBytes || prefix == config.Key ||
		strings.HasPrefix(prefix, config.Key+"/") || strings.HasPrefix(config.Key, prefix+"/") ||
		slots == 0 || slots > MaxObservationSlots {
		return nil, ErrObservationInvalid
	}
	reader, err := NewEtcdAdmissionReader(config)
	if err != nil {
		return nil, ErrObservationInvalid
	}
	authority := observationAuthority(reader, prefix)
	j := &EtcdObservationJournal{reader: reader, prefix: fmt.Sprintf("%s/authority-%x", prefix, authority),
		authority: authority, slots: slots, now: time.Now}
	j.admission = func(ctx context.Context) (Admission, error) {
		return reader.CurrentAdmission(ctx, config.InstallationID)
	}
	j.grant, j.revoke, j.txn = j.grantLease, j.revokeLease, j.transact
	return j, nil
}

func (j *EtcdObservationJournal) Close() error { return j.reader.Close() }

// Authority возвращает пин журнала, вычисленный из установленной конфигурации.
func (j *EtcdObservationJournal) Authority() [sha256.Size]byte { return j.authority }

func observationAuthority(reader *EtcdAdmissionReader, prefix string) [sha256.Size]byte {
	return sha256.Sum256(fmt.Appendf(nil, "iori/etcd-observation/v1\x00%s\x00%s\x00%s\x00%d",
		reader.installationID, reader.key, prefix, reader.clusterID))
}

func (j *EtcdObservationJournal) ReadEpoch(ctx context.Context) (ObservationEpoch, error) {
	if ctx.Err() != nil {
		return ObservationEpoch{}, ErrObservationUnavailable
	}
	admission, err := j.admission(ctx)
	if err != nil || ctx.Err() != nil || !admission.validGrant() || !validObservationRevision(admission.Revision) {
		return ObservationEpoch{}, ErrObservationUnavailable
	}
	return ObservationEpoch{authority: j.authority, revision: admission.Revision}, nil
}

// CheckObservationEpoch checks the live admission against the epoch of an
// authenticated observation window, including after its slot has been sealed.
func (j *EtcdObservationJournal) CheckObservationEpoch(ctx context.Context, window ObservationWindow) error {
	epoch, err := j.ReadEpoch(ctx)
	if err != nil || epoch.authority != window.Authority || epoch.revision != window.AdmissionRevision {
		return ErrObservationUnavailable
	}
	return nil
}

// Begin atomically occupies a quota slot under the supplied WAL admission.
// It must follow the target authorization performed against that sample.
func (j *EtcdObservationJournal) Begin(ctx context.Context, opening ObservationOpening, epoch ObservationEpoch) (ObservationWindow, error) {
	return j.BeginAny(ctx, []ObservationOpening{opening}, epoch)
}

// BeginAny tries the prepared slots in order under the original WAL admission.
// The caller prepares a scope digest for each candidate before calling BeginAny.
func (j *EtcdObservationJournal) BeginAny(ctx context.Context, openings []ObservationOpening, epoch ObservationEpoch) (ObservationWindow, error) {
	if !j.validOpenings(openings, j.now()) || epoch.authority != j.authority || !validObservationRevision(epoch.revision) {
		return ObservationWindow{}, ErrObservationInvalid
	}
	ctx, cancel := context.WithDeadline(ctx, openings[0].Deadline)
	defer cancel()
	if ctx.Err() != nil {
		return ObservationWindow{}, ErrObservationUnavailable
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return ObservationWindow{}, ErrObservationUnavailable
	}
	lease, err := j.grant(ctx)
	if err != nil || lease <= 0 {
		return ObservationWindow{}, ErrObservationUnavailable
	}
	window := ObservationWindow{ID: id, Authority: j.authority, AdmissionRevision: epoch.revision, LeaseID: lease}
	for index, opening := range openings {
		if index > 0 {
			// The last comparison definitely missed. Confirm that it did
			// not lose the WAL admission before attempting another slot.
			current, err := j.ReadEpoch(ctx)
			if err != nil || current != epoch {
				j.revoke(ctx, lease)
				if err != nil {
					return ObservationWindow{}, err
				}
				return ObservationWindow{}, ErrObservationConflict
			}
		}
		window.ObservationOpening = opening
		slot := j.windowKey(window)
		err := j.commit(ctx, window, []*etcdserverpb.Compare{observationVersion(slot, 0)}, slot, openingValue(window), false)
		if err == nil {
			return window, nil
		}
		if !errors.Is(err, ErrObservationConflict) {
			// An uncertain write can own the slot. Leave its lease to expire.
			return ObservationWindow{}, err
		}
	}
	j.revoke(ctx, lease)
	return ObservationWindow{}, ErrObservationConflict
}

// Claim reserves one admitted step. The service verifies the required
// predecessor receipts before supplying their exact persisted claims.
func (j *EtcdObservationJournal) Claim(ctx context.Context, window ObservationWindow, step uint16,
	binding [sha256.Size]byte, predecessors []ObservationClaim) (ObservationClaim, error) {
	return j.claim(ctx, window, step, binding, predecessors, false, observationAcceptedResult{})
}

// ClaimAfterAcceptance reserves a step only when every required predecessor
// has a durable acceptance for its exact claim. Acceptance and the step's
// one-use reservation are checked in the same WAL-bound transaction.
func (j *EtcdObservationJournal) ClaimAfterAcceptance(ctx context.Context, window ObservationWindow, step uint16,
	binding [sha256.Size]byte, predecessors []ObservationClaim) (ObservationClaim, error) {
	if len(predecessors) == 0 {
		return ObservationClaim{}, ErrObservationInvalid
	}
	return j.claim(ctx, window, step, binding, predecessors, true, observationAcceptedResult{})
}

// ClaimAfterAcceptedObservationResult reserves a dependent step only for the
// exact authenticated owner outcome that won the preceding acceptance CAS.
func (j *EtcdObservationJournal) ClaimAfterAcceptedObservationResult(ctx context.Context, window ObservationWindow, step uint16,
	binding [sha256.Size]byte, predecessor ObservationClaim, result [sha256.Size]byte) (ObservationClaim, error) {
	if result == ([sha256.Size]byte{}) {
		return ObservationClaim{}, ErrObservationInvalid
	}
	return j.claim(ctx, window, step, binding, []ObservationClaim{predecessor}, true,
		observationAcceptedResult{step: predecessor.Step, digest: result})
}

func (j *EtcdObservationJournal) claim(ctx context.Context, window ObservationWindow, step uint16,
	binding [sha256.Size]byte, predecessors []ObservationClaim, requireAcceptance bool,
	accepted observationAcceptedResult) (ObservationClaim, error) {
	now := j.now().UTC()
	if !j.validWindow(window, now) || step == 0 || step > window.Steps || binding == ([sha256.Size]byte{}) ||
		len(predecessors) >= int(step) {
		return ObservationClaim{}, ErrObservationInvalid
	}
	ctx, cancel := context.WithDeadline(ctx, window.Deadline)
	defer cancel()
	comparisons := j.windowComparisons(window)
	seen := make(map[uint16]bool, len(predecessors))
	for _, claim := range predecessors {
		if !validObservationClaim(claim, window) || claim.Step >= step || seen[claim.Step] {
			return ObservationClaim{}, ErrObservationInvalid
		}
		seen[claim.Step] = true
		value := claimValue(claim)
		comparisons = append(comparisons, observationValue(j.claimKey(window, claim.Step), value))
		if requireAcceptance {
			comparisons = append(comparisons, observationValue(j.acceptanceKey(window, claim.Step), accepted.value(claim)))
		}
	}
	nonce, err := uuid.NewRandom()
	if err != nil {
		return ObservationClaim{}, ErrObservationUnavailable
	}
	claim := ObservationClaim{Step: step, Nonce: nonce, Binding: binding, ClaimedAt: now}
	key := j.claimKey(window, step)
	comparisons = append(comparisons, observationVersion(key, 0))
	if err := j.commit(ctx, window, comparisons, key, claimValue(claim), false); err != nil {
		return ObservationClaim{}, err
	}
	return claim, nil
}

// Confirm reserves the live check that follows a claimed physical read. It
// succeeds once under the same window, claim and WAL admission as Claim.
func (j *EtcdObservationJournal) Confirm(ctx context.Context, window ObservationWindow, claim ObservationClaim) error {
	if !j.validWindow(window, j.now()) || !validObservationClaim(claim, window) {
		return ErrObservationInvalid
	}
	ctx, cancel := context.WithDeadline(ctx, window.Deadline)
	defer cancel()
	key := j.confirmationKey(window, claim.Step)
	comparisons := append(j.windowComparisons(window),
		observationValue(j.claimKey(window, claim.Step), claimValue(claim)), observationVersion(key, 0))
	return j.commit(ctx, window, comparisons, key, claimValue(claim), false)
}

// AcceptConfirmation records a successful late authorization. Only the exact
// reserved check under the live window and WAL admission can be accepted.
func (j *EtcdObservationJournal) AcceptConfirmation(ctx context.Context, window ObservationWindow, claim ObservationClaim) error {
	return j.acceptConfirmation(ctx, window, claim, observationAcceptedResult{})
}

// AcceptObservationResult records the authenticated outcome digest in the
// one-use acceptance. A different outcome cannot replace it using the same
// reserved claim or succeed as a predecessor of a dependent step.
func (j *EtcdObservationJournal) AcceptObservationResult(ctx context.Context, window ObservationWindow, claim ObservationClaim,
	result [sha256.Size]byte) error {
	if result == ([sha256.Size]byte{}) {
		return ErrObservationInvalid
	}
	return j.acceptConfirmation(ctx, window, claim, observationAcceptedResult{step: claim.Step, digest: result})
}

func (j *EtcdObservationJournal) acceptConfirmation(ctx context.Context, window ObservationWindow, claim ObservationClaim,
	accepted observationAcceptedResult) error {
	if !j.validWindow(window, j.now()) || !validObservationClaim(claim, window) {
		return ErrObservationInvalid
	}
	ctx, cancel := context.WithDeadline(ctx, window.Deadline)
	defer cancel()
	key, value := j.acceptanceKey(window, claim.Step), claimValue(claim)
	comparisons := append(j.windowComparisons(window), observationValue(j.claimKey(window, claim.Step), value),
		observationValue(j.confirmationKey(window, claim.Step), value), observationVersion(key, 0))
	return j.commit(ctx, window, comparisons, key, accepted.value(claim), false)
}

// SealOnce records the verified result and atomically releases this window's
// slot. The seal and its claims remain attached to the original lease.
func (j *EtcdObservationJournal) SealOnce(ctx context.Context, window ObservationWindow, claims []ObservationClaim,
	result [sha256.Size]byte) error {
	return j.sealOnce(ctx, window, claims, result, nil, observationAcceptedResult{})
}

// SealConfirmedOnce also requires successful late authorization for the exact
// claims at the installed step ordinals, in the same CAS as releasing the slot.
func (j *EtcdObservationJournal) SealConfirmedOnce(ctx context.Context, window ObservationWindow, claims []ObservationClaim,
	result [sha256.Size]byte, confirmedSteps []uint16) error {
	return j.sealOnce(ctx, window, claims, result, confirmedSteps, observationAcceptedResult{})
}

// SealConfirmedWithObservationResultOnce requires the exact accepted owner
// outcome at acceptedStep together with the other installed acceptances.
func (j *EtcdObservationJournal) SealConfirmedWithObservationResultOnce(ctx context.Context, window ObservationWindow,
	claims []ObservationClaim, result [sha256.Size]byte, confirmedSteps []uint16, acceptedStep uint16,
	acceptedResult [sha256.Size]byte) error {
	if acceptedStep == 0 || acceptedResult == ([sha256.Size]byte{}) {
		return ErrObservationInvalid
	}
	return j.sealOnce(ctx, window, claims, result, confirmedSteps,
		observationAcceptedResult{step: acceptedStep, digest: acceptedResult})
}

func (j *EtcdObservationJournal) sealOnce(ctx context.Context, window ObservationWindow, claims []ObservationClaim,
	result [sha256.Size]byte, confirmedSteps []uint16, accepted observationAcceptedResult) error {
	if !j.validWindow(window, j.now()) || len(claims) != int(window.Steps) || len(confirmedSteps) > len(claims) ||
		result == ([sha256.Size]byte{}) || accepted.step > window.Steps {
		return ErrObservationInvalid
	}
	ctx, cancel := context.WithDeadline(ctx, window.Deadline)
	defer cancel()
	comparisons := j.windowComparisons(window)
	for i, claim := range claims {
		if claim.Step != uint16(i+1) || !validObservationClaim(claim, window) {
			return ErrObservationInvalid
		}
		comparisons = append(comparisons, observationValue(j.claimKey(window, claim.Step), claimValue(claim)))
	}
	var seen [MaxObservationSteps + 1]bool
	for _, step := range confirmedSteps {
		if step == 0 || step > window.Steps || seen[step] {
			return ErrObservationInvalid
		}
		seen[step] = true
		comparisons = append(comparisons, observationValue(j.acceptanceKey(window, step), accepted.value(claims[step-1])))
	}
	if accepted.step != 0 && !seen[accepted.step] {
		return ErrObservationInvalid
	}
	return j.commit(ctx, window, comparisons, j.sealKey(window), fmt.Appendf(nil, "%x", result), true)
}

func (j *EtcdObservationJournal) validOpenings(openings []ObservationOpening, now time.Time) bool {
	if len(openings) == 0 || len(openings) > int(j.slots) {
		return false
	}
	first := openings[0]
	slots := make(map[uint8]bool, len(openings))
	digests := make(map[[sha256.Size]byte]bool, len(openings))
	for _, opening := range openings {
		if !j.validOpening(opening, now) || opening.Partition != first.Partition ||
			opening.Steps != first.Steps || !opening.Deadline.Equal(first.Deadline) ||
			slots[opening.Slot] || digests[opening.ScopeDigest] {
			return false
		}
		slots[opening.Slot] = true
		digests[opening.ScopeDigest] = true
	}
	return true
}

func (j *EtcdObservationJournal) validOpening(opening ObservationOpening, now time.Time) bool {
	return opening.Partition != ([sha256.Size]byte{}) && opening.ScopeDigest != ([sha256.Size]byte{}) &&
		opening.Slot < j.slots && opening.Steps > 0 && opening.Steps <= MaxObservationSteps &&
		opening.Deadline.Equal(time.UnixMilli(opening.Deadline.UnixMilli())) &&
		now.Before(opening.Deadline) && !opening.Deadline.After(now.Add(observationWindow))
}

func (j *EtcdObservationJournal) validWindow(window ObservationWindow, now time.Time) bool {
	return j.validOpening(window.ObservationOpening, now) && window.ID.Version() == 4 &&
		window.ID.Variant() == uuid.RFC4122 && window.Authority == j.authority &&
		validObservationRevision(window.AdmissionRevision) && window.LeaseID > 0
}

func validObservationRevision(revision uint64) bool {
	return revision > 0 && revision <= math.MaxInt64
}

func validObservationClaim(claim ObservationClaim, window ObservationWindow) bool {
	return claim.Step > 0 && claim.Step <= window.Steps && claim.Nonce.Version() == 4 &&
		claim.Nonce.Variant() == uuid.RFC4122 && claim.Binding != ([sha256.Size]byte{}) &&
		!claim.ClaimedAt.Before(window.Deadline.Add(-observationWindow)) && claim.ClaimedAt.Before(window.Deadline)
}

func (j *EtcdObservationJournal) windowKey(window ObservationWindow) string {
	return fmt.Sprintf("%s/%x/%d", j.prefix, window.Partition, window.Slot)
}

func (j *EtcdObservationJournal) claimKey(window ObservationWindow, step uint16) string {
	return fmt.Sprintf("%s/%s/claims/%d", j.windowKey(window), window.ID, step)
}

func (j *EtcdObservationJournal) confirmationKey(window ObservationWindow, step uint16) string {
	return j.claimKey(window, step) + "/confirmation"
}

func (j *EtcdObservationJournal) acceptanceKey(window ObservationWindow, step uint16) string {
	return j.claimKey(window, step) + "/accepted"
}

func (j *EtcdObservationJournal) sealKey(window ObservationWindow) string {
	return fmt.Sprintf("%s/%s/seal", j.windowKey(window), window.ID)
}

func openingValue(window ObservationWindow) []byte {
	return fmt.Appendf(nil, "%s/%x/%x/%d/%d/%d/%d", window.ID, window.Authority, window.ScopeDigest, window.Steps,
		window.Deadline.UnixMilli(), window.AdmissionRevision, window.LeaseID)
}

func claimValue(claim ObservationClaim) []byte {
	return fmt.Appendf(nil, "%s/%x/%s", claim.Nonce, claim.Binding, claim.ClaimedAt.UTC().Format(time.RFC3339Nano))
}

type observationAcceptedResult struct {
	step   uint16
	digest [sha256.Size]byte
}

func (r observationAcceptedResult) value(claim ObservationClaim) []byte {
	value := claimValue(claim)
	if r.step == claim.Step && r.step != 0 {
		return fmt.Appendf(value, "/result/v1/%x", r.digest)
	}
	return value
}

func (j *EtcdObservationJournal) windowComparisons(window ObservationWindow) []*etcdserverpb.Compare {
	return []*etcdserverpb.Compare{
		observationValue(j.windowKey(window), openingValue(window)), observationVersion(j.sealKey(window), 0),
	}
}

func observationValue(key string, value []byte) *etcdserverpb.Compare {
	return &etcdserverpb.Compare{Key: []byte(key), Target: etcdserverpb.Compare_VALUE,
		Result: etcdserverpb.Compare_EQUAL, TargetUnion: &etcdserverpb.Compare_Value{Value: value}}
}

func observationVersion(key string, version int64) *etcdserverpb.Compare {
	return &etcdserverpb.Compare{Key: []byte(key), Target: etcdserverpb.Compare_VERSION,
		Result: etcdserverpb.Compare_EQUAL, TargetUnion: &etcdserverpb.Compare_Version{Version: version}}
}

func (j *EtcdObservationJournal) commit(ctx context.Context, window ObservationWindow,
	comparisons []*etcdserverpb.Compare, key string, value []byte, releaseSlot bool) error {
	if ctx.Err() != nil || !j.now().Before(window.Deadline) {
		return ErrObservationUnavailable
	}
	comparisons = append(comparisons, &etcdserverpb.Compare{Key: []byte(j.reader.key), Target: etcdserverpb.Compare_MOD,
		Result: etcdserverpb.Compare_EQUAL, TargetUnion: &etcdserverpb.Compare_ModRevision{ModRevision: int64(window.AdmissionRevision)}})
	request := &etcdserverpb.TxnRequest{
		Compare: comparisons,
		Success: []*etcdserverpb.RequestOp{{Request: &etcdserverpb.RequestOp_RequestPut{
			RequestPut: &etcdserverpb.PutRequest{Key: []byte(key), Value: value, Lease: window.LeaseID},
		}}},
	}
	if releaseSlot {
		request.Success = append(request.Success, &etcdserverpb.RequestOp{Request: &etcdserverpb.RequestOp_RequestDeleteRange{
			RequestDeleteRange: &etcdserverpb.DeleteRangeRequest{Key: []byte(j.windowKey(window))},
		}})
	}
	applied, err := j.txn(ctx, request, window.AdmissionRevision)
	if err != nil || ctx.Err() != nil || !j.now().Before(window.Deadline) {
		return ErrObservationUnavailable
	}
	if !applied {
		return ErrObservationConflict
	}
	return nil
}

func (j *EtcdObservationJournal) grantLease(ctx context.Context) (int64, error) {
	if !ownerhttp.CertificateChainValidAt(j.reader.clientChain, j.now()) {
		return 0, ErrObservationUnavailable
	}
	member := j.reader.members[j.reader.preferred.Load()]
	ctx, stop := context.WithTimeout(metadata.NewOutgoingContext(ctx, nil), j.reader.timeout)
	defer stop()
	var remote peer.Peer
	response, err := etcdserverpb.NewLeaseClient(member.conn).LeaseGrant(ctx,
		&etcdserverpb.LeaseGrantRequest{TTL: observationLease}, grpc.Peer(&remote))
	if err != nil || response == nil || response.ID <= 0 || response.TTL != observationLease || response.Error != "" ||
		!j.acceptedResponse(ctx, member, response.Header, remote) {
		return 0, ErrObservationUnavailable
	}
	return response.ID, nil
}

func (j *EtcdObservationJournal) revokeLease(ctx context.Context, lease int64) {
	if !ownerhttp.CertificateChainValidAt(j.reader.clientChain, j.now()) {
		return
	}
	member := j.reader.members[j.reader.preferred.Load()]
	ctx, stop := context.WithTimeout(metadata.NewOutgoingContext(ctx, nil), j.reader.timeout)
	defer stop()
	_, _ = etcdserverpb.NewLeaseClient(member.conn).LeaseRevoke(ctx, &etcdserverpb.LeaseRevokeRequest{ID: lease})
}

func (j *EtcdObservationJournal) transact(ctx context.Context, request *etcdserverpb.TxnRequest, revision uint64) (bool, error) {
	if !ownerhttp.CertificateChainValidAt(j.reader.clientChain, j.now()) {
		return false, ErrObservationUnavailable
	}
	member := j.reader.members[j.reader.preferred.Load()]
	ctx, stop := context.WithTimeout(metadata.NewOutgoingContext(ctx, nil), j.reader.timeout)
	defer stop()
	var remote peer.Peer
	response, err := etcdserverpb.NewKVClient(member.conn).Txn(ctx, request, grpc.Peer(&remote))
	if err != nil || response == nil || !j.acceptedResponse(ctx, member, response.Header, remote) ||
		response.Header.Revision < int64(revision) {
		return false, ErrObservationUnavailable
	}
	if !response.Succeeded && len(response.Responses) == 0 {
		return false, nil
	}
	if !response.Succeeded || !validObservationWrites(response.Responses, len(request.Success)) ||
		response.Header.Revision <= int64(revision) {
		return false, ErrObservationUnavailable
	}
	return true, nil
}

func validObservationWrites(responses []*etcdserverpb.ResponseOp, writes int) bool {
	if (writes != 1 && writes != 2) || len(responses) != writes || responses[0].GetResponsePut() == nil {
		return false
	}
	if writes == 1 {
		return true
	}
	deletion := responses[1].GetResponseDeleteRange()
	return deletion.GetDeleted() == 1 && len(deletion.GetPrevKvs()) == 0
}

func (j *EtcdObservationJournal) acceptedResponse(ctx context.Context, member etcdMember,
	header *etcdserverpb.ResponseHeader, remote peer.Peer) bool {
	now := j.now()
	tlsInfo, ok := remote.AuthInfo.(credentials.TLSInfo)
	return ctx.Err() == nil && header != nil && header.ClusterId == j.reader.clusterID &&
		header.MemberId == member.id && header.RaftTerm != 0 && ok &&
		ownerhttp.PeerValidAt(tlsInfo.State, now) && ownerhttp.CertificateChainValidAt(j.reader.clientChain, now)
}

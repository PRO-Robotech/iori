// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"slices"
	"time"
	"unicode/utf8"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const statusJournalVersion = 1

var (
	errStatusRecovery  = errors.New("status reporting requires the protected journal for the active generation")
	errStatusCandidate = errors.New("status report requires a fresh full observation for the exact active generation and revision")
)

// StatusReporter submits observations to the private Iori listener.
type StatusReporter interface {
	ReportStatus(context.Context, *ioriv1.ReportStatusRequest, string) (*operation.Operation, error)
}

type statusJournal struct {
	Version    int                `json:"version"`
	Address    fenceproof.Address `json:"address"`
	Binding    string             `json:"binding"`
	Controller string             `json:"controller"`
	Pair       pair               `json:"pair"`
	// Keep both coordinates of the last accepted or definitively rejected
	// intent. Iori permits gaps between accepted observations.
	Sequence   int64         `json:"sequence"`
	ObservedAt time.Time     `json:"observedAt"`
	Pending    *statusIntent `json:"pending,omitempty"`
}

type statusIntent struct {
	Body []byte `json:"body"`
	Key  string `json:"key"`
}

// prepareStatusGeneration must run on a freshly read pending target, before
// submitting its activation barrier. An active target exposes no sequence
// high-water and cannot authorize initialization after journal loss.
func (j *Journal) prepareStatusGeneration(ctx context.Context, enrollment Enrollment, pending snapshot) error {
	controller, err := statusController(enrollment, pending, pendingMode)
	if err != nil {
		return err
	}
	release, err := j.statusReports.acquire(ctx, enrollment.Address.EnvironmentID)
	if err != nil {
		return err
	}
	defer release()
	if err := ctx.Err(); err != nil {
		return err
	}
	saved, err := j.loadStatus(enrollment)
	if err != nil {
		return err
	}
	if saved != nil {
		if saved.Controller != controller || (pending.pair != saved.Pair && !pending.pair.advances(saved.Pair)) {
			return errStatusRecovery
		}
		if pending.pair.Generation == saved.Pair.Generation {
			return j.syncDirectory()
		}
		// Iori denies replay for older generations as soon as a successor
		// becomes latest, including while the successor's barrier is pending.
	}
	return j.saveStatus(enrollment, &statusJournal{
		Version: statusJournalVersion, Address: enrollment.Address, Binding: enrollment.Binding,
		Controller: controller, Pair: pending.pair,
	})
}

type statusProgress uint8

const (
	statusNotSent statusProgress = iota
	statusSent
	// A replay has a durable outcome but its observation is already stale.
	// The caller may collect one fresh observation in the same pass.
	statusResample
)

// reportStatus runs against a freshly rechecked active snapshot. The candidate
// carries owner observations and their actual sampling timestamp, with the
// journal supplying the sequence. A nil candidate only recovers a pending
// report. Any pending report takes precedence over newly collected evidence.
//
// An attempt is reported even when a historical receipt only advances the
// generation cursor. Readiness is independently evaluated by Iori.
func (j *Journal) reportStatus(ctx context.Context, reporter StatusReporter, enrollment Enrollment, fresh snapshot,
	candidate *ioriv1.StatusReport, now func() time.Time) (*ioriv1.StatusReceipt, statusProgress, error) {
	controller, err := statusController(enrollment, fresh, activeMode)
	if err != nil {
		return nil, statusNotSent, err
	}
	if reporter == nil || now == nil {
		return nil, statusNotSent, errStatusRecovery
	}
	release, err := j.statusReports.acquire(ctx, enrollment.Address.EnvironmentID)
	if err != nil {
		return nil, statusNotSent, err
	}
	defer release()
	if err := ctx.Err(); err != nil {
		return nil, statusNotSent, err
	}

	saved, err := j.loadStatus(enrollment)
	if err != nil {
		return nil, statusNotSent, err
	}
	p := fresh.pair
	if saved == nil || saved.Controller != controller || saved.Pair.Generation != p.Generation ||
		(p != saved.Pair && !p.advances(saved.Pair)) {
		return nil, statusNotSent, errStatusRecovery
	}
	if saved.Pending == nil {
		if candidate == nil {
			return nil, statusNotSent, nil
		}
		if err := freezeStatus(enrollment, fresh, saved, candidate, now()); err != nil {
			return nil, statusNotSent, err
		}
		if err := j.saveStatus(enrollment, saved); err != nil {
			return nil, statusNotSent, err
		}
	} else if err := j.syncDirectory(); err != nil {
		// The original rename might have succeeded even if its directory
		// sync returned an error. Make it durable before any replay.
		return nil, statusNotSent, err
	}
	request, err := saved.request()
	if err != nil {
		return nil, statusNotSent, err
	}
	return j.sendStatus(ctx, reporter, enrollment, p, saved, request, now)
}

func (j *Journal) sendStatus(ctx context.Context, reporter StatusReporter, enrollment Enrollment, current pair,
	saved *statusJournal, request *ioriv1.ReportStatusRequest, now func() time.Time) (*ioriv1.StatusReceipt, statusProgress, error) {
	if err := ctx.Err(); err != nil {
		return nil, statusSent, err
	}
	timing := enrollment.installationTiming
	var started time.Time
	if timing != nil {
		started = time.Now()
		if timing.reportCount == 0 {
			timing.reportStartedAt = started
		}
		timing.reportCount++
	}
	op, sendErr := reporter.ReportStatus(ctx, request, saved.Pending.Key)
	if timing != nil {
		timing.reportRPC += time.Since(started)
	}
	if ctx.Err() != nil {
		return nil, statusSent, ctx.Err()
	}
	if sendErr != nil && !statusEvidenceRejected(sendErr) {
		return nil, statusSent, sendErr
	}
	// Use the frozen request as the reference even if a reporter reused or
	// modified the message it was passed.
	request, err := saved.request()
	if err != nil {
		return nil, statusSent, err
	}
	report := request.GetReport()
	var receipt *ioriv1.StatusReceipt
	if sendErr == nil {
		receipt, err = verifyStatusReceipt(op, enrollment.Address, saved.Controller, report)
		if err != nil {
			return nil, statusSent, err
		}
	}
	// An explicit evidence refusal says to replace the sample. An earlier
	// attempt may still commit, so never reuse its sequence or observedAt.
	// Iori's same-generation commit lock enforces strictly increasing order.
	saved.Sequence = report.GetSequence()
	saved.ObservedAt = report.GetObservedAt().AsTime()
	saved.Pending = nil
	if err := j.saveStatus(enrollment, saved); err != nil {
		return nil, statusSent, errors.Join(sendErr, err)
	}
	// Never discard a pending report on time alone. An explicit refusal
	// or the verified original receipt, followed by a durable cursor, is
	// required before collecting another observation.
	progress := statusSent
	// The journal lock, RPC and durable save can cross the deadline.
	// Use the clock at acknowledgement, not the start of the attempt.
	if !now().Before(saved.ObservedAt.Add(statusevidence.Freshness)) {
		progress = statusResample
	}
	if sendErr != nil || saved.Pair != current || receipt.GetResult() == store.ResultAcceptedHistory {
		return nil, progress, sendErr
	}
	if progress == statusSent {
		if timing != nil {
			timing.reportAcceptedAt = time.Now()
		}
		// A replay can be accepted before the next observation starts. Signal
		// only the frozen report verified against this receipt, after fsync.
		if len(report.GetComponents()) == 1 {
			state := report.GetComponents()[0].GetState()
			if state == "ready" && enrollment.observeReady != nil {
				enrollment.observeReady(current, saved.ObservedAt)
			}
			if state == "suspended" && enrollment.observeSuspended != nil {
				enrollment.observeSuspended(current, saved.ObservedAt)
			}
		}
	}
	return receipt, progress, nil
}

func statusController(enrollment Enrollment, current snapshot, mode string) (string, error) {
	address := enrollment.Address
	target := current.target.GetTarget()
	p := current.pair
	if !jwsv1.ValidID(address.AccountID) || !jwsv1.ValidID(address.ProjectID) ||
		!jwsv1.ValidApplicationID(address.ApplicationID) || !jwsv1.ValidEnvironmentID(address.EnvironmentID) ||
		!digestPattern.MatchString(enrollment.Binding) || len(enrollment.Owners) == 0 ||
		!p.valid() || current.mode != mode || target.GetMode() != mode || current.target.GetPlanState() != "usable" ||
		environmentAddress(target.GetAddress()) != address || target.GetGeneration() != p.Generation ||
		target.GetRevision() != p.Revision || current.target.GetProtectedTargetsDigest() != p.Digest ||
		len(target.GetAddress().ProtoReflect().GetUnknown()) != 0 || len(target.ProtoReflect().GetUnknown()) != 0 ||
		len(current.target.ProtoReflect().GetUnknown()) != 0 || !proto.Equal(current.policy, current.target.GetTrustedBuildState()) {
		return "", errTargetChanged
	}
	declaration := current.target.GetCurrent()
	if (target.Revision == nil) != (declaration == nil) ||
		(declaration != nil && (p.Revision <= 0 || declaration.GetRevision() != p.Revision)) ||
		(mode == activeMode && declaration.GetSpec() == nil) {
		return "", errTargetChanged
	}
	inventory := current.target.GetProtectedTargets()
	enrolled, digest, ok := store.CanonicalFenceTargets(targets(enrollment))
	if !ok || digest != p.Digest || len(inventory) != len(enrolled) {
		return "", errTargetChanged
	}
	reported := make([]store.FenceTarget, len(inventory))
	for i, item := range inventory {
		if item == nil || len(item.ProtoReflect().GetUnknown()) != 0 {
			return "", errTargetChanged
		}
		reported[i] = store.FenceTarget{Kind: item.GetKind(), TargetID: item.GetTargetId()}
	}
	canonical, _, ok := store.CanonicalFenceTargets(reported)
	if !ok || !slices.Equal(canonical, enrolled) {
		return "", errTargetChanged
	}
	controller := enrollment.Owners[0].ControllerID
	if !jwsv1.ValidID(controller) {
		return "", errTargetChanged
	}
	for _, owner := range enrollment.Owners {
		if owner.ControllerID != controller || owner.Address != address {
			return "", errTargetChanged
		}
	}
	return controller, nil
}

func freezeStatus(enrollment Enrollment, fresh snapshot, saved *statusJournal, candidate *ioriv1.StatusReport, now time.Time) error {
	p := fresh.pair
	if candidate.GetAssignmentGeneration() != p.Generation || candidate.GetSpecRevision() != p.Revision ||
		candidate.GetSequence() != 0 || saved.Sequence == math.MaxInt64 || candidate.GetObservedAt().CheckValid() != nil {
		return errStatusCandidate
	}
	observed := candidate.GetObservedAt().AsTime()
	declared := fresh.target.GetCurrent().GetCreatedAt()
	if !observed.After(saved.ObservedAt) || !now.Before(observed.Add(statusevidence.Freshness)) ||
		(declared != nil && (declared.CheckValid() != nil || observed.Before(declared.AsTime().Truncate(time.Millisecond)))) {
		return errStatusCandidate
	}
	report := proto.CloneOf(candidate)
	report.Sequence = saved.Sequence + 1
	if statusevidence.ValidateHeader(report, now) != nil || !fullStatusReport(fresh.target.GetCurrent().GetSpec(), report) {
		return errStatusCandidate
	}
	request := &ioriv1.ReportStatusRequest{EnvironmentId: enrollment.Address.EnvironmentID, Report: report}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(request)
	if err != nil {
		return errStatusCandidate
	}
	var nonce [24]byte
	rand.Read(nonce[:])
	saved.Pair = p
	saved.Pending = &statusIntent{Body: body, Key: "iori-controller-" + hex.EncodeToString(nonce[:])}
	return nil
}

func fullStatusReport(spec *ioriv1.ApplicationSpec, report *ioriv1.StatusReport) bool {
	observed := report.GetComponents()
	if len(observed) != len(spec.GetComponents()) {
		return false
	}
	expected := make(map[string]string, len(observed))
	for _, component := range spec.GetComponents() {
		id, kind := component.GetComponentId(), component.GetKind()
		if id == "" || kind == "" {
			return false
		}
		expected[id] = kind
	}
	for _, component := range observed {
		id := component.GetComponentId()
		if kind, ok := expected[id]; !ok || kind != component.GetKind() {
			return false
		}
		switch component.GetState() {
		case "ready":
			if len(component.GetReadyInstances()) == 0 {
				return false
			}
		case "succeeded", "failed":
			if component.GetKind() == "job" && (component.GetExecutionEvidenceRef() == "" ||
				component.GetCompletedAt().CheckValid() != nil || component.GetImageDigest() == "" || component.GetRuntimeImageDigest() == "") {
				return false
			}
		}
		delete(expected, id)
	}
	return len(expected) == 0
}

func verifyStatusReceipt(op *operation.Operation, address fenceproof.Address, controller string,
	report *ioriv1.StatusReport) (*ioriv1.StatusReceipt, error) {
	reply := op.GetResponse()
	receipt := new(ioriv1.StatusReceipt)
	if !op.GetDone() || !ids.IsValid(op.GetId(), "ior") || op.GetMetadata() != nil || op.GetPrincipalType() != "service_account" ||
		op.GetPrincipalId() != controller || op.GetCreatedBy() != controller || op.GetPrincipalDisplayName() != "" ||
		utf8.RuneCountInString(op.GetDescription()) > 256 || len(op.ProtoReflect().GetUnknown()) != 0 ||
		reply.GetTypeUrl() != "type.googleapis.com/"+string(receipt.ProtoReflect().Descriptor().FullName()) ||
		reply.UnmarshalTo(receipt) != nil || len(receipt.ProtoReflect().GetUnknown()) != 0 ||
		environmentAddress(receipt.GetAddress()) != address || len(receipt.GetAddress().ProtoReflect().GetUnknown()) != 0 ||
		receipt.GetCommittedAt().CheckValid() != nil || !proto.Equal(receipt.GetCommittedAt(), op.GetCreatedAt()) ||
		!proto.Equal(receipt.GetCommittedAt(), op.GetModifiedAt()) ||
		receipt.GetAssignmentGeneration() != report.GetAssignmentGeneration() || receipt.GetSpecRevision() != report.GetSpecRevision() ||
		receipt.GetSequence() != report.GetSequence() ||
		(receipt.GetResult() != store.ResultAccepted && receipt.GetResult() != store.ResultAcceptedHistory) {
		return nil, status.Error(codes.DataLoss, "private Iori returned a status receipt outside the enrolled observation")
	}
	return receipt, nil
}

func statusEvidenceRejected(err error) bool {
	failure := status.Convert(err)
	if failure.Code() != codes.InvalidArgument {
		return false
	}
	for _, detail := range failure.Details() {
		if info, ok := detail.(*errdetails.ErrorInfo); ok && info.GetDomain() == apierror.Domain && info.GetReason() == "EVIDENCE_INVALID" {
			return true
		}
	}
	return false
}

func (j *Journal) statusPath(enrollment Enrollment) string {
	return filepath.Join(j.directory, ".status-"+enrollment.Address.EnvironmentID+".json")
}

func (j *Journal) loadStatus(enrollment Enrollment) (*statusJournal, error) {
	path := j.statusPath(enrollment)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, errJournal
	}
	raw, err := trustedfile.Read(path, maxJournalBytes, true)
	if err != nil {
		return nil, errJournal
	}
	var saved statusJournal
	if err := json.Unmarshal(raw, &saved); err != nil || !saved.valid(enrollment) {
		return nil, errStatusRecovery
	}
	canonical, err := json.Marshal(&saved)
	if err != nil || !bytes.Equal(raw, canonical) {
		return nil, errStatusRecovery
	}
	return &saved, nil
}

func (j *Journal) saveStatus(enrollment Enrollment, saved *statusJournal) error {
	if !saved.valid(enrollment) {
		return errStatusRecovery
	}
	raw, err := json.Marshal(saved)
	if err != nil || len(raw) > maxJournalBytes || trustedfile.WritePrivate(j.statusPath(enrollment), raw) != nil {
		return errJournal
	}
	return nil
}

func (saved *statusJournal) valid(enrollment Enrollment) bool {
	if saved.Version != statusJournalVersion || saved.Address != enrollment.Address || saved.Binding != enrollment.Binding ||
		!jwsv1.ValidID(saved.Controller) || !saved.Pair.valid() || saved.Sequence < 0 ||
		(saved.Sequence == 0) != saved.ObservedAt.IsZero() || saved.ObservedAt.Nanosecond()%int(time.Millisecond) != 0 ||
		(saved.Sequence > 0 && saved.Pair.Revision == 0) {
		return false
	}
	if saved.Pending == nil {
		return true
	}
	_, err := saved.request()
	return err == nil
}

func (saved *statusJournal) request() (*ioriv1.ReportStatusRequest, error) {
	intent := saved.Pending
	request := new(ioriv1.ReportStatusRequest)
	if saved.Sequence == math.MaxInt64 || !reportKeyPattern.MatchString(intent.Key) || proto.Unmarshal(intent.Body, request) != nil {
		return nil, errStatusRecovery
	}
	report := request.GetReport()
	observed := report.GetObservedAt().AsTime()
	if request.GetEnvironmentId() != saved.Address.EnvironmentID || report.GetAssignmentGeneration() != saved.Pair.Generation ||
		report.GetSpecRevision() != saved.Pair.Revision || report.GetSequence() != saved.Sequence+1 ||
		!observed.After(saved.ObservedAt) || statusevidence.ValidateHeader(report, observed) != nil {
		return nil, errStatusRecovery
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(request)
	if err != nil || !bytes.Equal(raw, intent.Body) {
		return nil, errStatusRecovery
	}
	return request, nil
}

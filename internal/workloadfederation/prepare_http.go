// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

type prepareStage string

const (
	prepareStageTokenReview       prepareStage = "token-review"
	prepareStageResolve           prepareStage = "deployment-resolution"
	prepareStageOpeningApproval   prepareStage = "opening-approval"
	prepareStageClosingApproval   prepareStage = "closing-approval"
	prepareStageReleaseApproval   prepareStage = "release-approval"
	prepareStageApprovalChanged   prepareStage = "approval-changed"
	prepareStageOpeningProjection prepareStage = "opening-projection"
	prepareStagePod               prepareStage = "pod-observation"
	prepareStageClosingProjection prepareStage = "closing-projection"
	prepareStageClosingFence      prepareStage = "closing-fence"
	prepareStageClosingTarget     prepareStage = "closing-target"
	prepareStageLaunchAuthority   prepareStage = "launch-authority"
	prepareStageTokenExchange     prepareStage = "token-exchange"
	prepareStageCredentialRecheck prepareStage = "credential-recheck"
	prepareStageGuardProof        prepareStage = "guard-proof"
	prepareStageGuardDispatch     prepareStage = "guard-dispatch"
	prepareStageJobIssuance       prepareStage = "job-issuance"
	prepareStageUnclassified      prepareStage = "prepare-unclassified"
)

type prepareFailureKey struct{}
type prepareApprovalKey struct{}

type prepareDiagnostic struct {
	failure                              atomic.Pointer[prepareFailure]
	openingApproval, closingApproval     time.Duration
	tokenReview, resolve, exchange, read time.Duration
	releaseUntil                         time.Time
}

type prepareDispatchTiming struct {
	elapsed     time.Duration
	remainingMS int64
}

type prepareFailure struct {
	stage       prepareStage
	approval    prepareStage
	tokenReason prepareTokenReason
	remainingMS int64
	dispatch    prepareDispatchTiming
}

func remainingPrepareMS(ctx context.Context) int64 {
	if deadline, ok := ctx.Deadline(); ok {
		return max(0, time.Until(deadline).Milliseconds())
	}
	return -1
}

// Only the HTTP Prepare request records a stage. Keep the first failure when
// protected reads run concurrently.
func recordPrepareFailure(ctx context.Context, stage prepareStage) {
	recordPrepareFailureDetail(ctx, prepareFailure{stage: stage})
}

func recordPrepareFailureDetail(ctx context.Context, detail prepareFailure) {
	if diagnostic, ok := ctx.Value(prepareFailureKey{}).(*prepareDiagnostic); ok {
		detail.approval, _ = ctx.Value(prepareApprovalKey{}).(prepareStage)
		detail.remainingMS = remainingPrepareMS(ctx)
		diagnostic.failure.CompareAndSwap(nil, &detail)
	}
}

// NewPrepareHandler serves the delivery owner's protected HTTPS endpoint.
func NewPrepareHandler(owner *DeliveryOwner) (http.Handler, error) {
	if owner == nil || owner.broker == nil {
		return nil, ErrApprovalUnavailable
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		servePrepare(w, r, workloaddelivery.MaxPrepareDuration, owner.Prepare)
	}), nil
}

func servePrepare(w http.ResponseWriter, r *http.Request, budget time.Duration,
	prepare func(context.Context, workloaddelivery.PrepareRequest) ([]workloaddelivery.Value, *workloaddelivery.JobPrepareAcknowledgement, error)) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.TLS == nil || !r.TLS.HandshakeComplete || r.TLS.Version != tls.VersionTLS13 ||
		r.RequestURI != workloaddelivery.PreparePath || r.URL == nil || r.URL.RequestURI() != r.RequestURI {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	contentType := r.Header.Values("Content-Type")
	if r.Body == nil || r.ContentLength <= 0 || r.ContentLength > workloaddelivery.MaxPrepareRequest ||
		len(contentType) != 1 || contentType[0] != "application/json" || len(r.Header.Values("Content-Encoding")) != 0 ||
		len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("X-Vault-Token")) != 0 || len(r.Trailer) != 0 {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	started := time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), budget)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if limit := time.Now().Add(workloaddelivery.MaxPrepareDuration); deadline.After(limit) {
		deadline = limit
	}
	if err := http.NewResponseController(w).SetReadDeadline(deadline); err != nil && !errors.Is(err, http.ErrNotSupported) {
		http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, workloaddelivery.MaxPrepareRequest))
	defer clear(raw)
	var request workloaddelivery.PrepareRequest
	defer func() {
		clear(request.ProfileAssertion)
		clear(request.FederationAssertion)
	}()
	if err != nil || !jwsv1.DecodeCanonical(raw, &request) || !request.Valid() || ctx.Err() != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	if request.JobPrepareVersion == workloaddelivery.DurableJobPrepareVersion {
		jobCtx, cancelJob := context.WithDeadline(ctx, started.Add(workloaddelivery.MaxPrepareDuration))
		defer cancelJob()
		ctx = jobCtx
	}
	diagnostic := new(prepareDiagnostic)
	values, acknowledgement, err := prepare(context.WithValue(ctx, prepareFailureKey{}, diagnostic), request)
	defer clear(values)
	if err != nil || ctx.Err() != nil || values == nil || len(values) > 32 ||
		(acknowledgement != nil) != (request.JobPrepareVersion == workloaddelivery.DurableJobPrepareVersion) {
		status := http.StatusServiceUnavailable
		outcome := "unavailable"
		if errors.Is(err, ErrApprovalDenied) || errors.Is(err, ErrTokenReviewDenied) || errors.Is(err, access.ErrUnauthenticated) {
			status = http.StatusForbidden
			outcome = "denied"
		}
		http.Error(w, http.StatusText(status), status)
		detail := prepareFailure{stage: prepareStageUnclassified, remainingMS: remainingPrepareMS(ctx)}
		if recorded := diagnostic.failure.Load(); recorded != nil {
			detail = *recorded
		}
		fields := []any{"stage", string(detail.stage), "outcome", outcome,
			"elapsed_ms", time.Since(started).Milliseconds(), "stage_remaining_ms", detail.remainingMS,
			"request_remaining_ms", remainingPrepareMS(ctx)}
		if detail.approval != "" {
			fields = append(fields, "approval", string(detail.approval))
		}
		if detail.tokenReason != "" {
			fields = append(fields, "token_exchange_reason", string(detail.tokenReason))
		}
		if diagnostic.openingApproval > 0 {
			fields = append(fields, "opening_approval_ms", diagnostic.openingApproval.Milliseconds())
		}
		if diagnostic.closingApproval > 0 {
			fields = append(fields, "closing_approval_ms", diagnostic.closingApproval.Milliseconds())
		}
		if detail.stage == prepareStageGuardDispatch {
			fields = append(fields, "dispatch_ms", detail.dispatch.elapsed.Milliseconds(),
				"dispatch_start_remaining_ms", detail.dispatch.remainingMS)
		}
		slog.Warn("Iori workload Prepare failed", fields...)
		return
	}
	prepared := make([]workloaddelivery.PreparedValue, len(values))
	defer clear(prepared)
	for i, value := range values {
		prepared[i] = workloaddelivery.PreparedValue{FileName: value.FileName,
			Version: strconv.FormatInt(value.Version, 10), Value: value.Value}
	}
	response, err := workloaddelivery.EncodePrepare(workloaddelivery.PrepareResponse{
		Version: workloaddelivery.PrepareWireVersion, AttemptID: request.AttemptID, Pod: request.Pod, Values: prepared,
		JobAcknowledgement: acknowledgement,
	})
	defer clear(response)
	if err != nil || len(response) > workloaddelivery.MaxPrepareResponse || ctx.Err() != nil {
		http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
		return
	}
	if until := diagnostic.releaseUntil; !until.IsZero() {
		if !time.Now().Before(until) {
			http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
			return
		}
		if err := http.NewResponseController(w).SetWriteDeadline(until); err != nil {
			http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	if n, err := w.Write(response); err == nil && n == len(response) {
		slog.Info("Iori workload Prepare completed",
			"trace", workloaddelivery.PrepareTrace(request.AttemptID), "elapsed_ms", time.Since(started).Milliseconds(),
			"token_review_ms", diagnostic.tokenReview.Milliseconds(), "resolve_ms", diagnostic.resolve.Milliseconds(),
			"opening_approval_ms", diagnostic.openingApproval.Milliseconds(),
			"closing_approval_ms", diagnostic.closingApproval.Milliseconds(),
			"token_exchange_ms", diagnostic.exchange.Milliseconds(), "read_ms", diagnostic.read.Milliseconds())
	}
}

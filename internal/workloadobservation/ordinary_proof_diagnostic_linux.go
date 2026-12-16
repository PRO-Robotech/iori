// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

type ordinaryProofDiagnosticKey struct{}

type ordinaryProofDiagnostic struct {
	step, reason string
	started      time.Time
}

// WithOrdinaryProofDiagnostic scopes the diagnostic to one ordinary sampler
// RPC. The trace follows its synchronous reads and never contains identifiers.
func WithOrdinaryProofDiagnostic(ctx context.Context) context.Context {
	return context.WithValue(ctx, ordinaryProofDiagnosticKey{}, &ordinaryProofDiagnostic{})
}

// MarkOrdinaryProofStep records a fixed, code-defined label. Never pass
// identifiers, user input, or text from a downstream error as the step.
func MarkOrdinaryProofStep(ctx context.Context, step string) {
	if diagnostic, ok := ctx.Value(ordinaryProofDiagnosticKey{}).(*ordinaryProofDiagnostic); ok {
		*diagnostic = ordinaryProofDiagnostic{step: step, started: time.Now()}
	}
}

// OrdinaryProofDiagnostic returns only safe step and reason labels and the
// time spent since the last step started.
func OrdinaryProofDiagnostic(ctx context.Context) (step, reason string, elapsed time.Duration) {
	if diagnostic, ok := ctx.Value(ordinaryProofDiagnosticKey{}).(*ordinaryProofDiagnostic); ok && diagnostic.step != "" {
		return diagnostic.step, diagnostic.reason, time.Since(diagnostic.started)
	}
	return "", "", 0
}

// MarkOrdinaryProofFailure classifies known errors before an outer read
// replaces them with its public unavailable error. It retains only a label.
func MarkOrdinaryProofFailure(ctx context.Context, err error) {
	diagnostic, ok := ctx.Value(ordinaryProofDiagnosticKey{}).(*ordinaryProofDiagnostic)
	if !ok || err == nil {
		return
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		diagnostic.reason = "deadline"
	case errors.Is(err, context.Canceled):
		diagnostic.reason = "canceled"
	case errors.Is(err, kubeobserve.ErrPodShapeMismatch):
		diagnostic.reason = "shape_mismatch"
	case errors.Is(err, kubeobserve.ErrPodProvenanceMismatch):
		diagnostic.reason = "provenance_mismatch"
	case errors.Is(err, kubeobserve.ErrProfileIdentityMismatch):
		diagnostic.reason = "identity_mismatch"
	case errors.Is(err, kubeobserve.ErrInvalidResponse):
		diagnostic.reason = "invalid_response"
	case errors.Is(err, kubeobserve.ErrExpired):
		diagnostic.reason = "expired"
	case errors.Is(err, workloadfence.ErrStale):
		diagnostic.reason = "stale"
	}
}

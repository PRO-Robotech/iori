// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultpath

import (
	"context"
	"crypto/sha256"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/guardtiming"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

// Only metadata is admitted by the opening proof. A new signature over the
// Guard's challenge is required on this same connection for the actual read.
type nativeAdmission struct {
	access   workloadAccess
	close    func()
	proof    string
	deadline time.Time
}

func (h *WorkloadHandler) admitNative(ctx context.Context, w http.ResponseWriter, r *http.Request, original, proof string) (nativeAdmission, error) {
	var out nativeAdmission
	openingStarted := time.Now()
	metadata, err := h.native.verifier.VerifyObservationMetadata(openingStarted, proof)
	if _, ok := h.matchRead(r, metadata.Endpoint(), metadata.Reference(), metadata.AttemptID(), metadata.Deadline()); err != nil || !ok ||
		!h.matchesBindingProof(metadata.Reference(), metadata.DatabaseBindingDigests()) {
		return out, errIAMDenied
	}
	openingDeadline := openingStarted.Add(vaultkv.MaxOperationTime)
	if metadata.Deadline().Before(openingDeadline) {
		openingDeadline = metadata.Deadline()
	}
	opening, cancel := context.WithDeadline(ctx, openingDeadline)
	defer cancel()
	if opening.Err() != nil {
		return out, vaultkv.ErrUnavailable
	}
	guardtiming.Enter(opening, guardtiming.OpeningAuthentication)
	selected, closeScope, err := h.native.open(opening, metadata)
	out.close = closeScope
	if err != nil {
		return out, err
	}
	if opening.Err() != nil {
		return out, vaultkv.ErrUnavailable
	}
	actor, err := selected.authority.Authenticate(opening, original)
	if err != nil {
		return out, err
	}
	guardtiming.Enter(opening, guardtiming.OpeningProof)
	token := vaultgrant.ProtectedToken{Actor: actor, Issuer: selected.authority.Issuer(),
		Audience: selected.authority.Audience(), Digest: sha256.Sum256([]byte(original))}
	first, err := h.native.verifier.VerifyObservation(time.Now(), proof, token)
	if err != nil || opening.Err() != nil || !time.Now().Before(openingDeadline) || !validCaller(r.TLS, h.config.CallerURI) {
		return out, errIAMDenied
	}
	cancel()
	observationDeadline := time.Now().Add(workloaddelivery.MaxPrepareDuration)
	if actor.ExpiresAt.Before(observationDeadline) {
		observationDeadline = actor.ExpiresAt
	}
	observe, expire := context.WithDeadline(ctx, observationDeadline)
	observationDeadline, _ = observe.Deadline()
	guardtiming.Enter(observe, guardtiming.NativeObservation)
	enrollmentExpiry, err := selected.observe(observe, first)
	observationErr := observe.Err()
	expire()
	if err != nil || observationErr != nil || !time.Now().Before(observationDeadline) || !validCaller(r.TLS, h.config.CallerURI) {
		return out, vaultkv.ErrUnavailable
	}
	if !time.Now().Before(enrollmentExpiry) {
		return out, errIAMDenied
	}

	challenge, err := uuid.NewRandom()
	if err != nil || challenge.String() == first.AttemptID {
		return out, vaultkv.ErrUnavailable
	}
	// One deadline covers both the signed reply and the effect. Never grant
	// an additional operation window while waiting for the request body.
	deadline := time.Now().Add(h.config.Timeout)
	if enrollmentExpiry.Before(deadline) {
		deadline = enrollmentExpiry
	}
	if parent, ok := ctx.Deadline(); ok && parent.Before(deadline) {
		deadline = parent
	}
	if actor.ExpiresAt.Before(deadline) {
		deadline = actor.ExpiresAt
	}
	controller := http.NewResponseController(w)
	if !time.Now().Before(deadline) || controller.SetReadDeadline(deadline) != nil || controller.SetWriteDeadline(deadline) != nil {
		return out, vaultkv.ErrUnavailable
	}
	closing, endClosing := context.WithDeadline(ctx, deadline)
	defer endClosing()
	guardtiming.Enter(closing, guardtiming.Challenge)
	w.Header().Set(nativeWorkloadChallengeHeader, challenge.String())
	w.WriteHeader(http.StatusEarlyHints)
	w.Header().Del(nativeWorkloadChallengeHeader)
	raw, err := io.ReadAll(io.LimitReader(r.Body, workloadgrant.MaxProofBytes+1))
	defer clear(raw)
	if err != nil || len(raw) == 0 || len(raw) > workloadgrant.MaxProofBytes || len(r.Trailer) != 0 ||
		ctx.Err() != nil || !time.Now().Before(deadline) || !validCaller(r.TLS, h.config.CallerURI) {
		return out, errIAMDenied
	}
	out.proof = string(raw)
	guardtiming.Enter(closing, guardtiming.VerifyChallenge)
	last, err := h.native.verifier.VerifySignedMetadata(time.Now(), out.proof)
	if err != nil || last.AttemptID() != challenge.String() || last.Approval() != first.Approval ||
		last.Endpoint() != first.Endpoint || last.Reference() != first.Reference || !slices.Equal(last.Keys(), first.Keys) ||
		!slices.Equal(last.DatabaseBindingDigests(), first.DatabaseBindingDigests) {
		return out, errIAMDenied
	}
	if last.Deadline().Before(deadline) {
		deadline = last.Deadline()
	}
	out.deadline = deadline
	// Re-authentication creates a new request-local verification handle.
	// Compare the verified claims and original credential, never the handle.
	out.access = workloadAccess{authority: selected.authority, confirmRead: func(ctx context.Context, req workloadgrant.Request, _ string) (bool, error) {
		a := req.Token.Actor
		return ctx.Err() == nil && req.AttemptID == challenge.String() && req.Approval == first.Approval &&
			req.Endpoint == first.Endpoint && req.Reference == first.Reference && slices.Equal(req.Keys, first.Keys) &&
			slices.Equal(req.DatabaseBindingDigests, first.DatabaseBindingDigests) &&
			req.Token.Issuer == token.Issuer && req.Token.Audience == token.Audience && req.Token.Digest == token.Digest &&
			a.SubjectID == actor.SubjectID && a.ClientID == actor.ClientID && a.AccountID == actor.AccountID &&
			a.Level == actor.Level && a.InstallationController == actor.InstallationController && a.ExpiresAt.Equal(actor.ExpiresAt), nil
	}}
	return out, nil
}

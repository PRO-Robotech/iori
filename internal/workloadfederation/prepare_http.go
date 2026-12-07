// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// NewPrepareHandler serves the delivery owner's protected HTTPS endpoint.
func NewPrepareHandler(owner *DeliveryOwner) (http.Handler, error) {
	if owner == nil || owner.broker == nil || owner.observe == nil {
		return nil, ErrApprovalUnavailable
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		servePrepare(w, r, owner.Prepare)
	}), nil
}

func servePrepare(w http.ResponseWriter, r *http.Request,
	prepare func(context.Context, ApprovalQuery, []byte, []byte) ([]workloaddelivery.Value, error)) {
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
	ctx, cancel := context.WithTimeout(r.Context(), workloaddelivery.MaxPrepareDuration)
	defer cancel()
	deadline, _ := ctx.Deadline()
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
	values, err := prepare(ctx, request.Pod, request.ProfileAssertion, request.FederationAssertion)
	defer clear(values)
	if err != nil || ctx.Err() != nil || len(values) == 0 || len(values) > 32 {
		status := http.StatusServiceUnavailable
		if errors.Is(err, ErrApprovalDenied) || errors.Is(err, ErrTokenReviewDenied) || errors.Is(err, access.ErrUnauthenticated) {
			status = http.StatusForbidden
		}
		http.Error(w, http.StatusText(status), status)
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
	})
	defer clear(response)
	if err != nil || len(response) > workloaddelivery.MaxPrepareResponse || ctx.Err() != nil {
		http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(response)
}

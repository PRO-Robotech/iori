// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package nativeadmission

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

func serveNativeReview(w http.ResponseWriter, r *http.Request, path string,
	evaluate func(context.Context, nativeCreateRequest) response, unavailable func() *status,
) {
	w.Header().Set("Cache-Control", "no-store")
	if !ownerhttp.MatchesKubernetesWebhookURL(r.URL, path) {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "POST is required", http.StatusMethodNotAllowed)
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Encoding") != "" {
		http.Error(w, "application/json is required", http.StatusUnsupportedMediaType)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), reviewTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	_ = http.NewResponseController(w).SetReadDeadline(deadline)
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxReviewSize))
	defer clear(body)
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		http.Error(w, "admission review is too large", http.StatusRequestEntityTooLarge)
		return
	}
	if ctx.Err() != nil {
		http.Error(w, "admission request expired", http.StatusRequestTimeout)
		return
	}
	input, valid := decodeNativeReview(body)
	if err != nil || !valid {
		http.Error(w, "invalid admission review", http.StatusBadRequest)
		return
	}
	out := evaluate(ctx, *input.Request)
	if ctx.Err() != nil {
		out = response{UID: input.Request.UID, Status: unavailable()}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(review{APIVersion: reviewVersion, Kind: "AdmissionReview", Response: &out})
}

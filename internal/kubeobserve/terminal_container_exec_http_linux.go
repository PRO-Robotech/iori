// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

// NewTerminalContainerExecHandler serves terminal evidence for the pinned
// runtime epoch on a listener configured to verify client certificates.
func NewTerminalContainerExecHandler(scope ManifestBirthScope, readerURI string, timeout time.Duration, history TerminalContainerExecHistory) (http.Handler, error) {
	if !scope.valid() || !ownerhttp.ValidPeerURI(readerURI) || timeout <= 0 || timeout > maxTimeout || history == nil {
		return nil, ErrRuntimeConfig
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.EscapedPath() != TerminalContainerExecPath || r.URL.Opaque != "" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !manifestBirthPeer(r.TLS, readerURI) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if r.URL.IsAbs() || r.URL.Host != "" || r.URL.Fragment != "" || r.URL.ForceQuery || r.URL.RawQuery != "" ||
			r.URL.User != nil || len(r.Trailer) != 0 || r.ContentLength > maxBirthMessage ||
			len(r.Header.Values("Cookie")) != 0 || len(r.Header.Values("Authorization")) != 0 ||
			len(r.Header.Values("Proxy-Authorization")) != 0 || len(r.Header.Values("Content-Encoding")) != 0 {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || len(r.Header.Values("Content-Type")) != 1 || mediaType != "application/json" ||
			(len(params) != 0 && (len(params) != 1 || !strings.EqualFold(params["charset"], "utf-8"))) {
			http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBirthMessage))
		var request terminalContainerExecRequest
		if err != nil || len(r.Trailer) != 0 || !jwsv1.DecodeCanonical(raw, &request) ||
			request.Version != 1 || request.Kind != terminalContainerExecKind || !validTerminalContainerExecKey(request.Key) {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		requestID, err := uuid.Parse(request.RequestID)
		if err != nil || requestID == uuid.Nil || requestID.String() != request.RequestID {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		if request.Key.Scope != scope || !manifestBirthPeer(r.TLS, readerURI) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		const unavailable = "terminal container exec history unavailable"
		if ctx.Err() != nil {
			http.Error(w, unavailable, http.StatusServiceUnavailable)
			return
		}
		fact, err := history.ReadTerminalContainerExec(ctx, request.Key)
		if err != nil || ctx.Err() != nil || fact.Birth.Key != request.Key || !fact.valid() {
			http.Error(w, unavailable, http.StatusServiceUnavailable)
			return
		}
		readAt := time.Now().UTC()
		canonical, err := encodeBirthJournalRecord(terminalContainerExecResponse{
			Version: request.Version, Kind: request.Kind, RequestID: request.RequestID, Proof: fact, ReadAt: readAt,
		})
		if err != nil || ctx.Err() != nil || readAt.Before(fact.Birth.RecordedAt) || !manifestBirthPeer(r.TLS, readerURI) {
			http.Error(w, unavailable, http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write(canonical)
	}), nil
}

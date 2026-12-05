// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

// NewManifestBirthHandler exposes read-back for one independently maintained
// node CREATE journal. The listener must require and verify client certificates.
func NewManifestBirthHandler(scope ManifestBirthScope, peerURI string, timeout time.Duration, history ManifestBirthHistory) (http.Handler, error) {
	if !scope.valid() || !ownerhttp.ValidPeerURI(peerURI) || timeout <= 0 || timeout > maxTimeout || history == nil {
		return nil, ErrRuntimeConfig
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.EscapedPath() != ManifestBirthPath || r.URL.Opaque != "" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !manifestBirthPeer(r.TLS, peerURI) {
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
		var request manifestBirthRequest
		if err != nil || len(r.Trailer) != 0 || !jwsv1.DecodeCanonical(raw, &request) || request.Version != 1 || !request.Key.valid() {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		requestID, err := uuid.Parse(request.RequestID)
		if err != nil || requestID == uuid.Nil || requestID.String() != request.RequestID {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		if request.Key.Scope != scope || !manifestBirthPeer(r.TLS, peerURI) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		birth, err := history.ReadManifestBirth(ctx, request.Key)
		if err != nil || ctx.Err() != nil || birth.Key != request.Key || !birth.valid() {
			http.Error(w, "container CREATE history unavailable", http.StatusServiceUnavailable)
			return
		}
		reply, err := json.Marshal(manifestBirthResponse{Version: 1, RequestID: request.RequestID, Birth: birth, ReadAt: time.Now().UTC()})
		if err != nil {
			http.Error(w, "container CREATE history unavailable", http.StatusServiceUnavailable)
			return
		}
		canonical, err := jcs.Transform(reply)
		if err != nil || len(canonical) > maxBirthMessage || ctx.Err() != nil || !manifestBirthPeer(r.TLS, peerURI) {
			http.Error(w, "container CREATE history unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write(canonical)
	}), nil
}

func manifestBirthPeer(state *tls.ConnectionState, peerURI string) bool {
	return state != nil && state.Version == tls.VersionTLS13 && ownerhttp.PeerValidAt(*state, time.Now()) &&
		ownerhttp.MatchesPeerURI(state.PeerCertificates[0], peerURI)
}

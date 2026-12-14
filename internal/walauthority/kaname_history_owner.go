// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const (
	kanameHistoryPath      = "/v1/kaname/iori-history/confirm"
	kanameHistorySigScope  = "kaname.iori-history.confirm.v1\x00"
	maxKanameHistoryBody   = 8 << 10
	kanameHistoryNonceSize = 24
)

type kanameHistoryChallenge struct {
	InstallationID string               `json:"installationId"`
	Nonce          string               `json:"nonce"`
	Primary        kanameHistoryPrimary `json:"primary"`
}

type kanameHistoryProof struct {
	Fence      kanameHistoryFence `json:"fence"`
	ObservedAt time.Time          `json:"observedAt"`
	Signature  string             `json:"signature"`
}

// KanameHistoryOwnerConfig scopes the independent issuer to one installation,
// one Kaname caller and a signing key dedicated to history confirmations.
type KanameHistoryOwnerConfig struct {
	InstallationID string
	CallerURI      string
	Timeout        time.Duration
	SigningKey     ed25519.PrivateKey
}

type kanameHistoryOwner struct {
	installationID string
	callerURI      string
	timeout        time.Duration
	key            ed25519.PrivateKey
	reader         *EtcdKanameHistoryReader
}

// NewKanameHistoryOwner binds the confirmation route to one exact quorum
// reader. The server must require and verify client certificates and limit
// header and body read times.
func NewKanameHistoryOwner(config KanameHistoryOwnerConfig, reader *EtcdKanameHistoryReader) (http.Handler, error) {
	if reader == nil || reader.etcdExactReader == nil || reader.installationID != config.InstallationID ||
		!ownerhttp.ValidPeerURI(config.CallerURI) || config.Timeout <= 0 || config.Timeout > maxTimeout ||
		len(config.SigningKey) != ed25519.PrivateKeySize {
		return nil, errInvalidConfig
	}
	key := ed25519.NewKeyFromSeed(config.SigningKey[:ed25519.SeedSize])
	if !config.SigningKey.Equal(key) {
		clear(key)
		return nil, errInvalidConfig
	}
	return &kanameHistoryOwner{installationID: config.InstallationID, callerURI: config.CallerURI,
		timeout: config.Timeout, key: key, reader: reader}, nil
}

func (o *kanameHistoryOwner) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path != kanameHistoryPath || r.URL.RawPath != "" || r.URL.ForceQuery || r.URL.RawQuery != "" || r.URL.IsAbs() {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !o.authorized(r.TLS) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if !walJSONRequest(r.Header) {
		http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), o.timeout)
	defer cancel()
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxKanameHistoryBody))
	if err != nil {
		status := http.StatusBadRequest
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			status = http.StatusRequestEntityTooLarge
		}
		http.Error(w, "invalid history challenge", status)
		return
	}
	challenge, valid := decodeKanameHistoryChallenge(raw)
	if !valid {
		http.Error(w, "invalid history challenge", http.StatusBadRequest)
		return
	}
	if challenge.InstallationID != o.installationID {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	fence, err := o.reader.current(ctx, o.installationID)
	if err != nil || fence.Primary != challenge.Primary {
		http.Error(w, "registration history unavailable", http.StatusServiceUnavailable)
		return
	}
	body, err := signKanameHistory(o.key, challenge, fence, time.Now().UTC())
	if err != nil || len(body) > maxKanameHistoryBody || verificationExpired(ctx) {
		http.Error(w, "registration history unavailable", http.StatusServiceUnavailable)
		return
	}
	if !o.authorized(r.TLS) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

func (o *kanameHistoryOwner) authorized(state *tls.ConnectionState) bool {
	return state != nil && state.Version == tls.VersionTLS13 && authorizedWALCaller(state, o.callerURI)
}

func decodeKanameHistoryChallenge(raw []byte) (kanameHistoryChallenge, bool) {
	var challenge kanameHistoryChallenge
	if json.Unmarshal(raw, &challenge) != nil || !wireID.MatchString(challenge.InstallationID) || !challenge.Primary.valid() {
		return kanameHistoryChallenge{}, false
	}
	nonce, err := base64.RawURLEncoding.Strict().DecodeString(challenge.Nonce)
	if err != nil || len(nonce) != kanameHistoryNonceSize || base64.RawURLEncoding.EncodeToString(nonce) != challenge.Nonce {
		return kanameHistoryChallenge{}, false
	}
	canonical, err := json.Marshal(challenge)
	if err != nil || !bytes.Equal(raw, canonical) {
		return kanameHistoryChallenge{}, false
	}
	return challenge, true
}

func signKanameHistory(key ed25519.PrivateKey, challenge kanameHistoryChallenge, fence kanameHistoryFence, observedAt time.Time) ([]byte, error) {
	signed, err := json.Marshal(struct {
		Challenge  kanameHistoryChallenge `json:"challenge"`
		Fence      kanameHistoryFence     `json:"fence"`
		ObservedAt time.Time              `json:"observedAt"`
	}{challenge, fence, observedAt})
	if err != nil {
		return nil, err
	}
	signature := ed25519.Sign(key, append([]byte(kanameHistorySigScope), signed...))
	return json.Marshal(kanameHistoryProof{fence, observedAt, base64.RawURLEncoding.EncodeToString(signature)})
}

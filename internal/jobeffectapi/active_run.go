// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobeffectapi

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/wirejson"
)

const ActiveRunPath = "/v1/read-back-active-job"

const maxActiveRunBody = 4 << 10

// ActiveRunReaderConfig pins the owner and the independent read-back peers.
// The controller identified here may differ from the authenticated caller.
type ActiveRunReaderConfig struct {
	Scope        jobledger.Scope
	ControllerID string
	PeerURIs     []string
	Timeout      time.Duration
}

type ActiveRunObserver interface {
	ObserveActiveRun(context.Context, jobledger.ActiveRunQuery) error
}

type activeRunReader struct {
	config   ActiveRunReaderConfig
	observer ActiveRunObserver
}

// NewActiveRunReader serves only active run read-back over TLS 1.3. Its TLS
// server must verify client certificates and set a request read timeout.
func NewActiveRunReader(config ActiveRunReaderConfig, observer ActiveRunObserver) (http.Handler, error) {
	scope, address := config.Scope, config.Scope.Address
	if observer == nil || (reflect.ValueOf(observer).Kind() == reflect.Pointer && reflect.ValueOf(observer).IsNil()) ||
		config.Timeout < 0 || len(config.PeerURIs) == 0 || !namePattern.MatchString(address.AccountID) {
		return nil, jobledger.ErrInvalid
	}
	for _, id := range []string{config.ControllerID, scope.InstallationID, scope.OwnerID, scope.TargetID,
		address.ProjectID, address.ApplicationID, address.EnvironmentID} {
		if !jwsv1.ValidID(id) {
			return nil, jobledger.ErrInvalid
		}
	}
	peers := make(map[string]struct{}, len(config.PeerURIs))
	for _, peer := range config.PeerURIs {
		if _, duplicate := peers[peer]; duplicate || !ownerhttp.ValidPeerURI(peer) {
			return nil, jobledger.ErrInvalid
		}
		peers[peer] = struct{}{}
	}
	config.PeerURIs = slices.Clone(config.PeerURIs)
	if config.Timeout == 0 {
		config.Timeout = defaultTimeout
	}
	return &activeRunReader{config: config, observer: observer}, nil
}

func (h *activeRunReader) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.EscapedPath() != ActiveRunPath || r.URL.Opaque != "" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.authenticated(r) {
		fail(w, jobledger.ErrDenied)
		return
	}
	if r.URL.ForceQuery || r.URL.RawQuery != "" || r.URL.Fragment != "" || r.URL.User != nil || len(r.Trailer) != 0 ||
		len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Proxy-Authorization")) != 0 ||
		len(r.Header.Values(wirejson.VaultAuthorizationHeader)) != 0 || len(r.Header.Values("Cookie")) != 0 ||
		len(r.Header.Values("Content-Encoding")) != 0 {
		fail(w, jobledger.ErrInvalid)
		return
	}
	if !jsonRequest(r.Header.Values("Content-Type")) {
		http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.config.Timeout)
	defer cancel()
	packet, err := readActiveRunRequest(w, r)
	if err != nil {
		fail(w, err)
		return
	}
	if !h.authenticated(r) {
		fail(w, jobledger.ErrDenied)
		return
	}
	if ctx.Err() != nil {
		fail(w, ctx.Err())
		return
	}
	query, err := packet.query(h.config)
	if err == nil {
		err = h.observer.ObserveActiveRun(ctx, query)
	}
	if ctx.Err() != nil {
		fail(w, ctx.Err())
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	// All fields are ASCII, and the field order is the canonical JSON order.
	payload, err := json.Marshal(activeRunReply{RequestID: packet.RequestID, Result: "confirmed", Version: version})
	if err != nil {
		fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(payload)
}

func (h *activeRunReader) authenticated(r *http.Request) bool {
	if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || !ownerhttp.PeerValidAt(*r.TLS, time.Now()) {
		return false
	}
	return slices.ContainsFunc(h.config.PeerURIs, func(peer string) bool {
		return ownerhttp.MatchesPeerURI(r.TLS.PeerCertificates[0], peer)
	})
}

type activeRunRequest struct {
	Version          int           `json:"version"`
	RequestID        string        `json:"requestId"`
	OwnerID          string        `json:"ownerId"`
	TargetID         string        `json:"targetId"`
	ControllerID     string        `json:"controllerId"`
	Pair             pairWire      `json:"pair"`
	Key              activeRunKey  `json:"key"`
	DefinitionDigest string        `json:"definitionDigest"`
	ChangeDigest     string        `json:"changeDigest"`
	Slot             activeRunSlot `json:"slot"`
	JobUID           string        `json:"jobUid"`
}

type activeRunKey struct {
	InstallationID string           `json:"installationId"`
	Address        activeRunAddress `json:"address"`
	ComponentID    string           `json:"componentId"`
	RunKey         string           `json:"runKey"`
}

type activeRunAddress struct {
	AccountID     string `json:"accountId"`
	ProjectID     string `json:"projectId"`
	ApplicationID string `json:"applicationId"`
	EnvironmentID string `json:"environmentId"`
}

type activeRunSlot struct {
	ClusterID    string `json:"clusterId"`
	Namespace    string `json:"namespace"`
	NamespaceUID string `json:"namespaceUid"`
	Name         string `json:"name"`
}

type activeRunReply struct {
	RequestID string `json:"requestId"`
	Result    string `json:"result"`
	Version   int    `json:"version"`
}

func readActiveRunRequest(w http.ResponseWriter, r *http.Request) (activeRunRequest, error) {
	var packet activeRunRequest
	if r.ContentLength > maxActiveRunBody {
		return packet, &http.MaxBytesError{Limit: maxActiveRunBody}
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxActiveRunBody))
	if err != nil {
		var limit *http.MaxBytesError
		if errors.As(err, &limit) {
			return packet, limit
		}
		return packet, jobledger.ErrInvalid
	}
	if len(r.Trailer) != 0 || !utf8.Valid(raw) || !jwsv1.DecodeCanonical(raw, &packet) ||
		packet.Version != version || !jwsv1.ValidJTI(packet.RequestID) {
		return activeRunRequest{}, jobledger.ErrInvalid
	}
	return packet, nil
}

func (p activeRunRequest) query(config ActiveRunReaderConfig) (jobledger.ActiveRunQuery, error) {
	key := jobledger.Key{InstallationID: p.Key.InstallationID, Address: store.Address(p.Key.Address),
		ComponentID: p.Key.ComponentID, RunKey: p.Key.RunKey}
	slot := jobledger.Slot(p.Slot)
	if p.Pair.Revision == 0 || !namePattern.MatchString(key.ComponentID) || !jwsv1.ValidID(key.RunKey) ||
		!digestPattern.MatchString(p.DefinitionDigest) || !digestPattern.MatchString(p.ChangeDigest) ||
		!jwsv1.ValidID(slot.ClusterID) || !jwsv1.ValidID(slot.NamespaceUID) || !jwsv1.ValidJTI(p.JobUID) {
		return jobledger.ActiveRunQuery{}, jobledger.ErrInvalid
	}
	if p.OwnerID != config.Scope.OwnerID || p.TargetID != config.Scope.TargetID || p.ControllerID != config.ControllerID ||
		key.InstallationID != config.Scope.InstallationID || key.Address != config.Scope.Address ||
		slot.Namespace != config.Scope.Address.AccountID || slot.Name != jobledger.JobName(key) {
		return jobledger.ActiveRunQuery{}, jobledger.ErrDenied
	}
	return jobledger.ActiveRunQuery{Gate: jobledger.Gate{Scope: config.Scope, ControllerID: config.ControllerID,
		Pair: p.Pair.domain(), Open: true}, Key: key, Slot: slot, JobUID: p.JobUID,
		DefinitionDigest: p.DefinitionDigest, ChangeDigest: p.ChangeDigest}, nil
}

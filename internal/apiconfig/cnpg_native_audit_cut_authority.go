// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/PRO-Robotech/corelib/httpbody"
	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const (
	cnpgAuditArmPath       = "/internal/iori/v1/cnpg-native-audit-arm"
	cnpgAuditArmedPath     = "/internal/iori/v1/cnpg-native-audit-armed"
	cnpgAuditChallengePath = "/internal/iori/v1/cnpg-native-audit-challenge"
	cnpgAuditBarrierPath   = "/internal/iori/v1/cnpg-native-audit-barrier"
)

type cnpgAuditArmRequest struct {
	Version    int                                     `json:"version"`
	Checkpoint dbordereffect.CNPGNativeAuditCheckpoint `json:"checkpoint"`
}

type cnpgAuditArmedRequest struct {
	Version int                                        `json:"version"`
	Epoch   dbordereffect.CNPGNativeAuditCoverageEpoch `json:"epoch"`
}

type cnpgAuditChallengeRequest struct {
	Version int `json:"version"`
}

type cnpgAuditChallengeResponse struct {
	Version    int                                        `json:"version"`
	ExchangeID string                                     `json:"exchangeId"`
	Challenge  string                                     `json:"challenge"`
	Epoch      dbordereffect.CNPGNativeAuditCoverageEpoch `json:"epoch"`
	Deadline   time.Time                                  `json:"deadline"`
}

type cnpgAuditBarrierRequest struct {
	Version    int                                  `json:"version"`
	ExchangeID string                               `json:"exchangeId"`
	Barrier    dbordereffect.CNPGNativeAuditBarrier `json:"barrier"`
}

type cnpgAuditCutAuthority struct {
	coverage        *dbordereffect.CNPGNativeAuditCoverage
	kind            *dbordereffect.CNPGKindAuditWindow
	publication     *cnpgKindPublication
	guard           *cnpgKindGuardReconciler
	createAudit     *cnpgKindCreateAuditWorker
	qualification   *cnpgKindQualificationWorker
	migrationBroker *cnpgKindMigrationBrokerWorker
	password        *cnpgKindPasswordWriter
	kindReady       func(context.Context) bool
	kindGrants      *cnpgMaterialGrants
	epoch           dbordereffect.CNPGNativeAuditCoverageEpoch
	webhookName     string
	signingKey      ed25519.PrivateKey

	mu      sync.Mutex
	pending *cnpgAuditCutExchange
}

type cnpgAuditCutExchange struct {
	id          string
	query       dbordereffect.CNPGNativeAuditCutQuery
	ctx         context.Context
	readerValid func(time.Time) bool
	result      chan []byte

	// Both fields are protected by the authority's mutex.
	offeredAt time.Time
	claimed   bool
}

func (a *cnpgAuditCutAuthority) serveReader(w http.ResponseWriter, r *http.Request) {
	switch {
	case a.kind == nil && cnpgAuditExactPath(r, assignmentDatabaseAuditPath):
		a.serveCut(w, r)
	case cnpgAuditExactPath(r, cnpgAuditArmedPath):
		a.serveArmed(w, r)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (a *cnpgAuditCutAuthority) serveCut(w http.ResponseWriter, r *http.Request) {
	var request assignmentDatabaseAuditRequest
	if !readCNPGNativeAuditPacket(w, r, &request) {
		return
	}
	if request.Version != 1 || !jwsv1.ValidJTI(request.Query.Challenge) ||
		request.Query.Create == (dbordereffect.CNPGCreateAuditQuery{}) ||
		request.Query.Qualification != (dbordereffect.CNPGQualificationAuditQuery{}) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if request.Query.Create.WebhookName != a.webhookName || !a.coverage.AllowsCreateCutRequest(request.Query) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	body, err := a.requestCut(r.Context(), request.Query, func(now time.Time) bool { return ownerhttp.PeerValidAt(*r.TLS, now) })
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

func (a *cnpgAuditCutAuthority) serveArmed(w http.ResponseWriter, r *http.Request) {
	var request cnpgAuditArmedRequest
	if !readCNPGNativeAuditPacket(w, r, &request) {
		return
	}
	switch {
	case request.Version != 1:
		w.WriteHeader(http.StatusBadRequest)
	case request.Epoch != a.epoch:
		w.WriteHeader(http.StatusForbidden)
	case !a.armed(r.Context()) || r.Context().Err() != nil:
		w.WriteHeader(http.StatusServiceUnavailable)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func (a *cnpgAuditCutAuthority) serveOps(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !cnpgAuditExactPath(r, "/readyz") && !cnpgAuditExactPath(r, "/livez") {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.URL.Path == "/readyz" && (!a.publicationReady() || !a.intakeReady() || (a.kindReady != nil && !a.kindReady(r.Context()))) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *cnpgAuditCutAuthority) requestCut(ctx context.Context, query dbordereffect.CNPGNativeAuditCutQuery,
	readerValid func(time.Time) bool,
) ([]byte, error) {
	if _, bounded := ctx.Deadline(); !bounded || ctx.Err() != nil || !readerValid(time.Now()) || !a.coverage.Armed() {
		return nil, dborderowner.ErrUnavailable
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	exchange := &cnpgAuditCutExchange{id: id.String(), query: query, ctx: ctx, readerValid: readerValid, result: make(chan []byte, 1)}
	a.mu.Lock()
	if active := a.pending; active != nil && (active.claimed || active.ctx.Err() == nil) {
		a.mu.Unlock()
		return nil, dborderowner.ErrUnavailable
	}
	a.pending = exchange
	a.mu.Unlock()
	defer a.releaseExchange(exchange, false)

	select {
	case body := <-exchange.result:
		if len(body) > 0 && ctx.Err() == nil && readerValid(time.Now()) {
			return body, nil
		}
	case <-ctx.Done():
	}
	return nil, dborderowner.ErrUnavailable
}

// serveLifecycle handles arming, challenges and barriers on the lifecycle listener.
func (a *cnpgAuditCutAuthority) serveLifecycle(w http.ResponseWriter, r *http.Request) {
	switch {
	case cnpgAuditExactPath(r, cnpgAuditArmPath):
		a.arm(w, r)
	case cnpgAuditExactPath(r, cnpgAuditChallengePath):
		a.offerChallenge(w, r)
	case cnpgAuditExactPath(r, cnpgAuditBarrierPath):
		a.confirmBarrier(w, r)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (a *cnpgAuditCutAuthority) arm(w http.ResponseWriter, r *http.Request) {
	var request cnpgAuditArmRequest
	if !readCNPGNativeAuditPacket(w, r, &request) {
		return
	}
	if request.Version != 1 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if r.Context().Err() != nil || a.coverage.Arm(r.TLS, request.Checkpoint) != nil || r.Context().Err() != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *cnpgAuditCutAuthority) offerChallenge(w http.ResponseWriter, r *http.Request) {
	var request cnpgAuditChallengeRequest
	if !readCNPGNativeAuditPacket(w, r, &request) {
		return
	}
	if request.Version != 1 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	a.mu.Lock()
	exchange := a.pending
	if exchange == nil || !exchange.offeredAt.IsZero() || exchange.ctx.Err() != nil {
		a.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	exchange.offeredAt = time.Now().UTC()
	deadline, _ := exchange.ctx.Deadline()
	a.mu.Unlock()
	body, err := json.Marshal(cnpgAuditChallengeResponse{Version: 1, ExchangeID: exchange.id, Challenge: exchange.query.Challenge,
		Epoch: a.epoch, Deadline: deadline.UTC()})
	if err != nil || len(body) > assignmentDatabaseAuditLimit || r.Context().Err() != nil ||
		!ownerhttp.PeerValidAt(*r.TLS, time.Now()) || exchange.ctx.Err() != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

func (a *cnpgAuditCutAuthority) claimExchange(id string) *cnpgAuditCutExchange {
	a.mu.Lock()
	defer a.mu.Unlock()
	exchange := a.pending
	if exchange == nil || exchange.id != id || exchange.offeredAt.IsZero() || exchange.claimed || exchange.ctx.Err() != nil {
		return nil
	}
	exchange.claimed = true
	return exchange
}

func (a *cnpgAuditCutAuthority) releaseExchange(exchange *cnpgAuditCutExchange, completed bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pending == exchange && (completed || !exchange.claimed) {
		a.pending = nil
	}
}

func (a *cnpgAuditCutAuthority) confirmBarrier(w http.ResponseWriter, r *http.Request) {
	var request cnpgAuditBarrierRequest
	if !readCNPGNativeAuditPacket(w, r, &request) {
		return
	}
	if request.Version != 1 || !jwsv1.ValidJTI(request.ExchangeID) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	exchange := a.claimExchange(request.ExchangeID)
	if exchange == nil {
		w.WriteHeader(http.StatusConflict)
		return
	}
	defer a.releaseExchange(exchange, true)
	// Use the earlier request deadline and stop verification if either connection leaves.
	deadline, _ := exchange.ctx.Deadline()
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	stop := context.AfterFunc(exchange.ctx, cancel)
	defer stop()

	body := a.verifyCut(ctx, exchange, r.TLS, request.Barrier)
	exchange.result <- body
	if len(body) == 0 {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *cnpgAuditCutAuthority) verifyCut(ctx context.Context, exchange *cnpgAuditCutExchange, boundary *tls.ConnectionState,
	barrier dbordereffect.CNPGNativeAuditBarrier,
) []byte {
	if barrier.Challenge != exchange.query.Challenge || barrier.DrainedAt.Before(exchange.offeredAt) || exchange.ctx.Err() != nil {
		return nil
	}
	prefix, err := a.coverage.VerifyPrefix(ctx, boundary, barrier)
	if err != nil {
		return nil
	}
	cut, err := prefix.NativeCut(exchange.query)
	if err != nil {
		return nil
	}
	message, err := dbordereffect.CNPGNativeAuditCutProofBody(cut)
	if err != nil || !validCNPGNativeAuditExchange(ctx, exchange, boundary) {
		return nil
	}
	signature := base64.RawURLEncoding.EncodeToString(ed25519.Sign(a.signingKey, message))
	body, err := json.Marshal(assignmentDatabaseAuditResponse{Version: 1, Cut: cut, Signature: signature})
	if err != nil || len(body) > assignmentDatabaseAuditLimit || !validCNPGNativeAuditExchange(ctx, exchange, boundary) {
		return nil
	}
	return body
}

func validCNPGNativeAuditExchange(ctx context.Context, exchange *cnpgAuditCutExchange, boundary *tls.ConnectionState) bool {
	now := time.Now()
	return ctx.Err() == nil && exchange.ctx.Err() == nil && exchange.readerValid(now) && ownerhttp.PeerValidAt(*boundary, now)
}

func cnpgAuditExactPath(r *http.Request, path string) bool {
	return r.RequestURI == path && r.URL.RequestURI() == path
}

func readCNPGNativeAuditPacket(w http.ResponseWriter, r *http.Request, into any) bool {
	return readBoundedCNPGNativeAuditPacket(w, r, into, assignmentDatabaseAuditLimit)
}

func readBoundedCNPGNativeAuditPacket(w http.ResponseWriter, r *http.Request, into any, limit int64) bool {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return false
	}
	if r.Header.Get("Content-Type") != "application/json" || len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return false
	}
	if r.ContentLength <= 0 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 {
		w.WriteHeader(http.StatusBadRequest)
		return false
	}
	if httpbody.Cap(w, r, limit) {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return false
	}
	raw, err := io.ReadAll(r.Body)
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		w.WriteHeader(http.StatusRequestEntityTooLarge)
	case r.Context().Err() != nil:
		w.WriteHeader(http.StatusServiceUnavailable)
	case err != nil || !decodeDatabaseOwnerPacket(raw, into):
		w.WriteHeader(http.StatusBadRequest)
	default:
		return true
	}
	return false
}

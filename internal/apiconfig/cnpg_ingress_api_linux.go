//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/PRO-Robotech/corelib/httpbody"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
)

const (
	cnpgIngressAPIPath  = "/internal/iori/v1/database-ingress"
	cnpgIngressPage     = "workloads.list"
	cnpgIngressDesired  = "workloads.desired"
	cnpgIngressVerify   = "workloads.confirm"
	cnpgMigrationPage   = "migrations.list"
	cnpgMigrationVerify = "migrations.confirm"
	cnpgMigrationClosed = "migrations.closed"
	cnpgIngressPull     = "status.pending"
	cnpgIngressComplete = "status.observed"
)

type cnpgIngressAPIKey struct{}

// Each proxy invocation binds its own delivery and metadata listeners before
// either one starts serving. There is no process-global service registry.
func WithProxyIngressAPI(ctx context.Context) context.Context {
	return context.WithValue(ctx, cnpgIngressAPIKey{}, &cnpgIngressAPI{wait: newCNPGIngressWaitQueue(ctx)})
}

func proxyIngressAPI(ctx context.Context) *cnpgIngressAPI {
	api, _ := ctx.Value(cnpgIngressAPIKey{}).(*cnpgIngressAPI)
	return api
}

type cnpgIngressAPI struct {
	wait       *cnpgIngressWaitQueue
	source     *cnpgNetworkSource
	migrations *cnpgIngressMigrations
}

type cnpgIngressMessage struct {
	RequestID    string          `json:"requestId"`
	NamespaceUID string          `json:"namespaceUid"`
	Action       string          `json:"action"`
	Outcome      string          `json:"outcome,omitempty"`
	Body         json.RawMessage `json:"body"`
}

// The private database admission listener authenticates the controller
// certificate (chain, URI, SPKI and role) before dispatching this path.
func (a *cnpgIngressAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	now := time.Now()
	if r.RequestURI != cnpgIngressAPIPath || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 ||
		len(r.TLS.PeerCertificates) == 0 || !ownerhttp.PeerValidAt(*r.TLS, now) ||
		len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Proxy-Authorization")) != 0 ||
		len(r.Header.Values("Cookie")) != 0 || len(r.Header.Values("X-Vault-Token")) != 0 {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.Header.Get("Content-Type") != "application/json" || len(r.Header.Values("Content-Type")) != 1 ||
		len(r.Header.Values("Content-Encoding")) != 0 || len(r.Trailer) != 0 {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	if httpbody.Cap(w, r, cnpgNetworkObjectLimit) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	end := now.Add(workloaddelivery.MaxPrepareDuration)
	if expiry := r.TLS.PeerCertificates[0].NotAfter; expiry.Before(end) {
		end = expiry
	}
	ctx, cancel := context.WithDeadline(r.Context(), end)
	defer cancel()
	raw, err := io.ReadAll(r.Body)
	var msg cnpgIngressMessage
	if err != nil || !decodeDatabaseOwnerPacket(raw, &msg) || msg.Outcome != "" || !jwsv1.ValidJTI(msg.RequestID) ||
		!jwsv1.ValidJTI(msg.NamespaceUID) || len(r.Trailer) != 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	// Only the exact, authenticated migration proof may consume the full
	// Prepare budget. Leave metadata, page and status deadlines unchanged.
	if msg.Action == cnpgMigrationVerify || msg.Action == cnpgMigrationClosed {
		if err := http.NewResponseController(w).SetWriteDeadline(end); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
	}
	data, err := a.dispatch(ctx, msg)
	if ctx.Err() != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	switch {
	case err == nil:
		msg.Outcome = "ok"
	case unavailableIngressProof(err):
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	case errors.Is(err, dborderowner.ErrDenied), errors.Is(err, dborderowner.ErrNotFound), errors.Is(err, workloadfederation.ErrApprovalDenied):
		data = nil
		msg.Outcome = "denied"
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	msg.Body, err = json.Marshal(data)
	if err != nil || len(msg.Body) > cnpgNetworkPageLimit {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	response, err := json.Marshal(msg)
	if err != nil || len(response) > cnpgNetworkPageLimit || ctx.Err() != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(response)
}

func (a *cnpgIngressAPI) dispatch(ctx context.Context, msg cnpgIngressMessage) (any, error) {
	if a.source == nil || a.source.network == nil || a.source.network.namespaceUID != msg.NamespaceUID ||
		!jwsv1.ValidJTI(msg.NamespaceUID) || ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	switch msg.Action {
	case cnpgIngressPage, cnpgIngressDesired:
		var address store.Address
		if !decodeDatabaseOwnerPacket(msg.Body, &address) ||
			(!(msg.Action == cnpgIngressPage && address == (store.Address{})) && !validIngressAddress(address)) {
			return nil, dborderowner.ErrDenied
		}
		if msg.Action == cnpgIngressDesired {
			return a.source.desired(ctx, cnpgNetworkCandidate{address: address})
		}
		records, err := a.source.page(ctx, address)
		if err != nil {
			return nil, err
		}
		// Never expose the signed admission record, private plan or DSN.
		addresses := make([]store.Address, 0, len(records))
		for _, record := range records {
			if !validIngressAddress(record.address) {
				return nil, dborderowner.ErrUnavailable
			}
			addresses = append(addresses, record.address)
		}
		return addresses, nil
	case cnpgIngressVerify:
		var intent cnpgNetworkIntent
		if !decodeDatabaseOwnerPacket(msg.Body, &intent) || !intent.valid() || intent.NamespaceUID != msg.NamespaceUID {
			return nil, dborderowner.ErrDenied
		}
		return a.source.network.check(ctx, intent)
	case cnpgMigrationPage, cnpgMigrationVerify, cnpgMigrationClosed:
		if a.migrations == nil || a.migrations.namespaceUID != msg.NamespaceUID {
			return nil, dborderowner.ErrUnavailable
		}
		return a.migrations.dispatch(ctx, msg)
	case cnpgIngressPull:
		if !decodeDatabaseOwnerPacket(msg.Body, &struct{}{}) {
			return nil, dborderowner.ErrDenied
		}
		return a.wait.pull(ctx)
	case cnpgIngressComplete:
		var result cnpgIngressWaitResult
		if !decodeDatabaseOwnerPacket(msg.Body, &result) {
			return nil, dborderowner.ErrDenied
		}
		return struct{}{}, a.wait.complete(result)
	}
	return nil, dborderowner.ErrDenied
}

// A partial failure can include a denial of one input. It does not prove
// that authority over the whole lease or revision has been withdrawn.
func unavailableIngressProof(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, dborderowner.ErrUnavailable) || errors.Is(err, workloadfederation.ErrApprovalUnavailable) ||
		errors.Is(err, jobledger.ErrUnavailable)
}

func validIngressAddress(address store.Address) bool {
	return jwsv1.ValidID(address.AccountID) && jwsv1.ValidID(address.ProjectID) &&
		jwsv1.ValidApplicationID(address.ApplicationID) && jwsv1.ValidEnvironmentID(address.EnvironmentID)
}

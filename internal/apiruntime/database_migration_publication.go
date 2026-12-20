// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/PRO-Robotech/corelib/httpbody"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
)

func (c Config) mountCNPGMigrationPublicationRead(ctx context.Context, server *http.Server, pool *pgxpool.Pool, wal store.WALAuthority,
	directory *databaseEnrollmentAuthority,
) error {
	private := c.DatabaseMigration.SigningKey
	if len(private) != ed25519.PrivateKeySize {
		return dborderowner.ErrInvalid
	}
	read, err := dbordereffect.NewCNPGMigrationAPILeaseReader(ctx, pool, wal)
	if err != nil {
		return err
	}
	jobObservations, err := store.NewMigrationJobObservationStore(ctx, pool, wal)
	if err != nil {
		return err
	}
	directory.migrationReads = read
	authority := cnpgMigrationPublicationAuthority{
		directory: directory, approval: private.Public().(ed25519.PublicKey), slots: make(chan struct{}, 4),
		peer: c.VaultProjectionAuthority.CNPGMigrationReadPeer,
	}
	authority.mount(server)
	migrationJobObservationAuthority{
		journal: jobObservations, lease: read, approval: authority.approval, peer: authority.peer, slots: make(chan struct{}, 4),
	}.mount(server)
	if uid := c.VaultProjectionAuthority.CNPGMigrationBrokerRecipientUID; uid != "" {
		broker, err := store.NewMigrationBrokerWorkStore(ctx, pool, wal)
		if err != nil {
			return err
		}
		migrationBrokerWorkAuthority{
			journal: broker, lease: read, approval: authority.approval, peer: authority.peer, slots: make(chan struct{}, 8), recipientUID: uid,
		}.mount(server)
	}
	return nil
}

func (a cnpgMigrationPublicationAuthority) mount(server *http.Server) {
	base := server.Handler
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == kindidentity.DatabaseMigrationPublicationReadPath {
			a.ServeHTTP(w, r)
			return
		}
		base.ServeHTTP(w, r)
	})
}

type cnpgMigrationPublicationAuthority struct {
	directory *databaseEnrollmentAuthority
	approval  ed25519.PublicKey
	peer      func(context.Context, *tls.ConnectionState) (bool, error)
	slots     chan struct{}
}

func (a cnpgMigrationPublicationAuthority) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	serveCNPGMigrationObservation(w, r, kindidentity.DatabasePublicationReadLimit, a.slots, a.peer,
		func(bool) bool { return true }, a.observe)
}

func serveCNPGMigrationObservation(w http.ResponseWriter, r *http.Request, limit int,
	slots chan struct{}, peer func(context.Context, *tls.ConnectionState) (bool, error), allow func(bool) bool,
	observe func(context.Context, []byte, bool) (any, int, time.Time),
) {
	w.Header().Set("Cache-Control", "no-store")
	if r.RequestURI != r.URL.Path {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.TLS == nil || !ownerhttp.PeerValidAt(*r.TLS, time.Now()) || len(r.Header.Values("Authorization")) != 0 ||
		len(r.Header.Values("Proxy-Authorization")) != 0 || len(r.Header.Values("X-Vault-Token")) != 0 || len(r.Header.Values("Cookie")) != 0 {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	ctx, stop := context.WithTimeout(r.Context(), dborderowner.DatabaseProviderProbeLifetime)
	defer stop()
	holder, err := peer(ctx, r.TLS)
	if err != nil {
		w.WriteHeader(cnpgMigrationReadError(err))
		return
	}
	if !allow(holder) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" ||
		len(r.Header.Values("Content-Encoding")) != 0 || len(r.Trailer) != 0 {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	if httpbody.Cap(w, r, int64(limit)) {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	deadline, _ := ctx.Deadline()
	response := http.NewResponseController(w)
	if err := response.SetReadDeadline(deadline); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	raw, err := io.ReadAll(r.Body)
	if err != nil || len(r.Trailer) != 0 {
		var overflow *http.MaxBytesError
		if errors.As(err, &overflow) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	result, status, until := observe(ctx, raw, holder)
	if status != http.StatusOK {
		w.WriteHeader(status)
		return
	}
	if deadline.Before(until) {
		until = deadline
	}
	current, err := peer(ctx, r.TLS)
	body, encodeErr := json.Marshal(result)
	if err != nil || current != holder || !time.Now().Before(until) || ctx.Err() != nil || encodeErr != nil ||
		len(body) > limit || response.SetWriteDeadline(until) != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

func (a cnpgMigrationPublicationAuthority) observe(ctx context.Context, raw []byte, holder bool) (any, int, time.Time) {
	var packet kindidentity.DatabaseMigrationReadPacket
	if !kindidentity.DecodeDatabaseMigrationReadPacket(raw, &packet) || !packet.Request.Valid(time.Now()) || packet.Request.Migration == nil {
		return nil, http.StatusBadRequest, time.Time{}
	}
	if err := a.checkRequest(ctx, packet, holder); err != nil {
		return nil, cnpgMigrationReadError(err), time.Time{}
	}
	selector, err := json.Marshal(packet.Request)
	if err != nil {
		return nil, http.StatusBadRequest, time.Time{}
	}
	result, status, until := a.directory.publicationRead(ctx, "migration", selector)
	if status != http.StatusOK {
		return nil, status, time.Time{}
	}
	if err := a.checkRequest(ctx, packet, holder); err != nil {
		return nil, cnpgMigrationReadError(err), time.Time{}
	}
	return result, status, until
}

func (a cnpgMigrationPublicationAuthority) checkRequest(ctx context.Context, packet kindidentity.DatabaseMigrationReadPacket, holder bool) error {
	selector := packet.Request.Migration
	if selector == nil || holder != (selector.Lease != nil) || holder != (packet.Permit != nil) {
		return dborderowner.ErrDenied
	}
	if !holder {
		return nil
	}
	permit, lease := packet.Permit, *selector.Lease
	if permit.Approval.SubjectID != selector.Subject || !permit.ValidForLease(a.approval, lease, time.Now()) {
		return dborderowner.ErrDenied
	}
	return a.directory.confirmMigrationPublicationLease(ctx, lease)
}

func (a *databaseEnrollmentAuthority) confirmMigrationPublicationLease(ctx context.Context, lease dbordereffect.CNPGMigrationLeaseRequest) error {
	if a.migrationReads == nil {
		return dborderowner.ErrUnavailable
	}
	current, err := a.migrationReads(ctx, lease)
	if err != nil {
		return err
	}
	if current.Request != lease || !current.Valid() || !time.Now().Before(lease.ExpiresAt) ||
		(current.Phase != dbordereffect.CNPGMigrationReserved && current.Phase != dbordereffect.CNPGMigrationIssued) {
		return dborderowner.ErrDenied
	}
	return nil
}

func cnpgMigrationReadError(err error) int {
	if errors.Is(err, dborderowner.ErrDenied) {
		return http.StatusForbidden
	}
	return http.StatusServiceUnavailable
}

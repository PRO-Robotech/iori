// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/google/uuid"
)

const (
	ACLOrigin    = "https://iori-api-projection.prt-iori.svc.cluster.local:11444"
	ACLServer    = "spiffe://iori-kind.local/owners/iori-api"
	ACLCaller    = "spiffe://iori-kind.local/ns/prt-iori/sa/iori-vault-projection-reconcile"
	HeadPath     = "/v1/read-vault-projection-head"
	ReservePath  = "/v1/reserve-vault-projection"
	SettlePath   = "/v1/settle-vault-projection"
	FencePath    = "/v1/read-vault-projection-fence"
	controlLimit = 16 << 10
)

func ControlPath(path string) bool {
	switch path {
	case HeadPath, ReservePath, SettlePath, FencePath:
		return true
	}
	return false
}

// Control contains only API-owned dependencies. Journal operations are scoped to
// one installation. No caller can supply an upstream address, SQL or WAL proof.
type Control struct {
	InstallationID string
	ProfileDigest  string
	TargetID       string
	Journal        ApplicationJournal
	Fence          effectreadback.WorkloadFenceReader
}

type journalCommand struct {
	Key         ProjectionKey `json:"key"`
	Attempt     string        `json:"attempt,omitempty"`
	CancelNonce string        `json:"cancelNonce,omitempty"`
	Digest      string        `json:"digest,omitempty"`
	Number      int64         `json:"number,omitempty"`
	State       string        `json:"state,omitempty"`
}

type journalReply struct {
	State    string   `json:"state"`
	Revision Revision `json:"revision"`
}

func exactJSON(raw []byte, out any) bool {
	if len(raw) == 0 || len(raw) > controlLimit || json.Unmarshal(raw, out) != nil {
		return false
	}
	encoded, err := json.Marshal(out)
	return err == nil && bytes.Equal(raw, encoded)
}

func (c Control) journal(ctx context.Context, path string, q journalCommand) (journalReply, error) {
	if !q.Key.Valid() || q.Key.InstallationID != c.InstallationID || q.Key.ProfileDigest != c.ProfileDigest {
		return journalReply{}, ErrProjectionUnavailable
	}
	var revision Revision
	var err error
	switch path {
	case HeadPath:
		if q != (journalCommand{Key: q.Key}) {
			return journalReply{}, ErrProjectionUnavailable
		}
		revision, err = c.Journal.ReadApplied(ctx, q.Key)
	case ReservePath, SettlePath:
		if q.CancelNonce != "" {
			nonce, parseErr := uuid.Parse(q.CancelNonce)
			if path != SettlePath || q.State != "cancel" || q.Number < 1 || q.Attempt != "" ||
				parseErr != nil || nonce.String() != q.CancelNonce || !validProjectionAttempt(q.Key, q.Digest, nonce) {
				return journalReply{}, ErrProjectionUnavailable
			}
			revision = Revision{Number: q.Number, Digest: q.Digest}
			err = c.Journal.cancelUnused(ctx, q.Key, revision, nonce)
			break
		}
		id, parseErr := uuid.Parse(q.Attempt)
		if parseErr != nil || id.String() != q.Attempt || !validProjectionAttempt(q.Key, q.Digest, id) {
			return journalReply{}, ErrProjectionUnavailable
		}
		if path == ReservePath {
			switch {
			case q.Number == 0 && q.State == "reserve":
				revision, err = c.Journal.ReserveProjection(ctx, q.Key, q.Digest, id)
			case q.Number > 0 && q.State == "start":
				revision = Revision{Number: q.Number, Digest: q.Digest}
				err = c.Journal.StartProjection(ctx, q.Key, revision, id)
			default:
				return journalReply{}, ErrProjectionUnavailable
			}
		} else {
			if q.Number < 1 || q.State != "applied" && q.State != "disabled" {
				return journalReply{}, ErrProjectionUnavailable
			}
			revision = Revision{Number: q.Number, Digest: q.Digest}
			err = c.Journal.SettleProjection(ctx, q.Key, revision, id, q.State == "applied")
		}
	default:
		return journalReply{}, ErrProjectionUnavailable
	}
	switch {
	case err == errReservationConflict && path == SettlePath && q.State == "cancel":
		return journalReply{State: "conflict"}, nil
	case errors.Is(err, ErrProjectionPending):
		return journalReply{State: "pending"}, nil
	case errors.Is(err, ErrProjectionNotReady) && path == HeadPath:
		return journalReply{State: "absent"}, nil
	case err != nil || revision.Number < 1 || !journalDigestPattern.MatchString(revision.Digest):
		return journalReply{}, ErrProjectionUnavailable
	}
	return journalReply{State: "confirmed", Revision: revision}, nil
}

// ServeAuthorized is mounted exclusively behind the API's live Kaname admission.
func (c Control) ServeAuthorized(w http.ResponseWriter, r *http.Request) {
	path := r.URL.EscapedPath()
	if r.Method != "POST" || !ControlPath(path) || r.URL.RawQuery != "" || r.URL.ForceQuery ||
		len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" ||
		len(r.Header.Values("Content-Encoding")) > 0 || c.Journal == nil || c.Fence == nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, controlLimit))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var reply any
	if path == FencePath {
		var q effectreadback.WorkloadFenceQuery
		if !exactJSON(raw, &q) || q.InstallationID != c.InstallationID ||
			q.Target != (store.FenceTarget{Kind: "workloads", TargetID: c.TargetID}) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reply, err = c.Fence.ReadWorkloadFence(r.Context(), q)
	} else {
		var q journalCommand
		if !exactJSON(raw, &q) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reply, err = c.journal(r.Context(), path, q)
	}
	payload, encodeErr := json.Marshal(reply)
	if err != nil || encodeErr != nil || len(payload) > controlLimit || r.Context().Err() != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(payload)
}

type ControlClient struct {
	clients map[string]*ownerhttp.Client
	unused  reservationCancellations
}

func NewControlClient(config ownerhttp.Config) (*ControlClient, error) {
	if config.Federation == nil || config.Origin != ACLOrigin || config.PeerURI != ACLServer || config.Timeout <= 0 || config.Timeout > 3*time.Second {
		return nil, ErrProjectionUnavailable
	}
	c := &ControlClient{clients: make(map[string]*ownerhttp.Client)}
	for _, path := range []string{HeadPath, ReservePath, SettlePath, FencePath} {
		config.Path = path
		config.RequestLimit, config.ResponseLimit = controlLimit, controlLimit
		config.MinTLSVersion = tls.VersionTLS13
		client, err := ownerhttp.New(config)
		if err != nil {
			return nil, err
		}
		c.clients[path] = client
	}
	return c, nil
}

func (c *ControlClient) call(ctx context.Context, path string, in, out any) error {
	raw, err := json.Marshal(in)
	if err != nil || ctx.Err() != nil {
		return ErrProjectionUnavailable
	}
	client := c.clients[path]
	reply, err := client.Post(ctx, raw)
	// A retry uses exactly the same attempt and never repeats an OpenBao write.
	if err != nil && ctx.Err() == nil && (path == ReservePath || path == SettlePath) {
		reply, err = client.Post(ctx, raw)
	}
	if err != nil || ctx.Err() != nil || !exactJSON(reply, out) {
		return ErrProjectionUnavailable
	}
	return nil
}

func (c *ControlClient) journal(ctx context.Context, path string, command journalCommand) (Revision, error) {
	var result journalReply
	if err := c.call(ctx, path, command, &result); err != nil {
		return Revision{}, err
	}
	if result.Revision == (Revision{}) {
		if result.State == "conflict" && path == SettlePath && command.State == "cancel" {
			return Revision{}, errReservationConflict
		}
		if result.State == "pending" && path == HeadPath {
			return Revision{}, errors.Join(ErrProjectionNotReady, ErrProjectionPending)
		}
		if result.State == "pending" && path == ReservePath {
			return Revision{}, ErrProjectionPending
		}
		if result.State == "absent" && path == HeadPath {
			return Revision{}, ErrProjectionNotReady
		}
	}
	if result.State != "confirmed" || result.Revision.Number < 1 || !journalDigestPattern.MatchString(result.Revision.Digest) ||
		(command.Digest != "" && result.Revision.Digest != command.Digest) || (command.Number > 0 && result.Revision.Number != command.Number) {
		return Revision{}, ErrProjectionUnavailable
	}
	return result.Revision, nil
}

func (c *ControlClient) ReadApplied(ctx context.Context, key ProjectionKey) (Revision, error) {
	return c.journal(ctx, HeadPath, journalCommand{Key: key})
}
func (c *ControlClient) Apply(ctx context.Context, key ProjectionKey, digest string, check func(context.Context) bool, reconcile func(context.Context) (string, error)) (Revision, error) {
	return c.unused.applyReserved(ctx, c, key, digest, check, reconcile)
}
func (c *ControlClient) ReserveProjection(ctx context.Context, key ProjectionKey, digest string, id uuid.UUID) (Revision, error) {
	return c.journal(ctx, ReservePath, journalCommand{Key: key, Digest: digest, Attempt: id.String(), State: "reserve"})
}
func (c *ControlClient) StartProjection(ctx context.Context, key ProjectionKey, revision Revision, id uuid.UUID) error {
	_, err := c.journal(ctx, ReservePath, journalCommand{Key: key, Number: revision.Number, Digest: revision.Digest, Attempt: id.String(), State: "start"})
	return err
}
func (c *ControlClient) cancelUnused(ctx context.Context, key ProjectionKey, revision Revision, nonce uuid.UUID) error {
	_, err := c.journal(ctx, SettlePath, journalCommand{Key: key, Number: revision.Number, Digest: revision.Digest, CancelNonce: nonce.String(), State: "cancel"})
	return err
}
func (c *ControlClient) SettleProjection(ctx context.Context, key ProjectionKey, revision Revision, id uuid.UUID, applied bool) error {
	state := "disabled"
	if applied {
		state = "applied"
	}
	_, err := c.journal(ctx, SettlePath, journalCommand{Key: key, Number: revision.Number, Digest: revision.Digest, Attempt: id.String(), State: state})
	return err
}
func (c *ControlClient) ReadWorkloadFence(ctx context.Context, q effectreadback.WorkloadFenceQuery) (effectreadback.WorkloadFenceObservation, error) {
	started := time.Now()
	var observation effectreadback.WorkloadFenceObservation
	if err := c.call(ctx, FencePath, q, &observation); err != nil {
		return effectreadback.WorkloadFenceObservation{}, err
	}
	return effectreadback.CheckFreshWorkloadFence(ctx, observation, started)
}

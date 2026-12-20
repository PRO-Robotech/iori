// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	cnpgKindCreateAuditLifetime = 8 * time.Second
	cnpgKindCreateAuditLimit    = cnpgKindObservationLimit + assignmentDatabaseAuditLimit
)

type cnpgKindCreateAuditSelector struct {
	Query     dbordereffect.CNPGNativeAuditCutQuery `json:"query"`
	ExpiresAt time.Time                             `json:"expiresAt"`
}

type cnpgKindCreateAuditRequest struct {
	Action      string                       `json:"action"`
	Nonce       string                       `json:"nonce"`
	Selector    *cnpgKindCreateAuditSelector `json:"selector,omitempty"`
	Observation *cnpgKindObservationResponse `json:"observation,omitempty"`
}

type cnpgKindCreateAuditResponse struct {
	Nonce       string                        `json:"nonce"`
	Pending     []cnpgKindCreateAuditSelector `json:"pending,omitempty"`
	Observation *cnpgKindObservationResponse  `json:"observation,omitempty"`
}

type cnpgKindCreateAuditCall func(context.Context, cnpgKindCreateAuditRequest) (cnpgKindCreateAuditResponse, error)

type cnpgKindCreateAuditRepository interface {
	ReadCNPGKindCreateAudit(context.Context, string, string) ([]store.CNPGKindCreateAuditRecord, error)
	AdvanceCNPGKindCreateAudit(context.Context, string, store.CNPGKindCreateAuditRecord) error
}

type cnpgKindCreateAuditAuthority struct {
	peers *cnpgKindWriterFenceAuthority
	store cnpgKindCreateAuditRepository
	slots chan struct{}
}

func (a cnpgKindCreateAuditAuthority) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	auth := a.peers.beginStateRequest(w, r, dbordereffect.CNPGKindCreateAuditStatePath, cnpgKindReaderURI, a.slots)
	if auth == nil {
		return
	}
	defer auth.release()
	var request cnpgKindCreateAuditRequest
	limit := int64(assignmentDatabaseAuditLimit)
	if auth.witness {
		limit = cnpgKindCreateAuditLimit
	}
	if !readBoundedCNPGNativeAuditPacket(w, r.WithContext(auth.ctx), &request, limit) {
		return
	}
	reply, err := a.exchange(auth.ctx, auth.peer, auth.witness, request)
	if err != nil {
		w.WriteHeader(cnpgProjectionStateError(err, store.ErrCNPGKindCreateAuditConflict))
		return
	}
	var deadline time.Time
	if request.Selector != nil {
		deadline = request.Selector.ExpiresAt
	}
	a.peers.writeStateResponse(w, r.TLS, auth, reply, cnpgKindCreateAuditLimit, deadline)
}

func (a cnpgKindCreateAuditAuthority) exchange(ctx context.Context, peer cnpgGuardStatePeer, witness bool,
	q cnpgKindCreateAuditRequest,
) (cnpgKindCreateAuditResponse, error) {
	deny := cnpgKindCreateAuditResponse{}
	if !jwsv1.ValidJTI(q.Nonce) || !q.allowed(witness) {
		return deny, dborderowner.ErrDenied
	}
	epoch := cnpgKindCreateAuditEpoch(peer.epoch)
	epochUID := a.peers.profile.AuditEpochUID
	reply := cnpgKindCreateAuditResponse{Nonce: q.Nonce}
	now := time.Now()
	if q.Action == "pending" {
		rows, err := a.store.ReadCNPGKindCreateAudit(ctx, epochUID, "")
		if err != nil {
			return deny, err
		}
		for _, row := range rows {
			var selector cnpgKindCreateAuditSelector
			if !decodeDatabaseOwnerPacket(row.Selector, &selector) || row.Challenge != selector.Query.Challenge ||
				!selector.ExpiresAt.Equal(row.ExpiresAt) || !selector.valid(epoch, peer.epoch.CreateWebhookName, now) || len(row.Observation) != 0 {
				continue
			}
			reply.Pending = append(reply.Pending, selector)
		}
		return reply, nil
	}
	selector := *q.Selector
	if !selector.valid(epoch, peer.epoch.CreateWebhookName, now) || selector.Query.Challenge == q.Nonce {
		return deny, dborderowner.ErrDenied
	}
	raw, err := json.Marshal(selector)
	if err != nil || len(raw) > assignmentDatabaseAuditLimit {
		return deny, dborderowner.ErrInvalid
	}
	if q.Action == "read" {
		rows, err := a.store.ReadCNPGKindCreateAudit(ctx, epochUID, selector.Query.Challenge)
		if err != nil {
			return deny, err
		}
		if len(rows) != 1 || rows[0].Challenge != selector.Query.Challenge || !rows[0].ExpiresAt.Equal(selector.ExpiresAt) ||
			!bytes.Equal(rows[0].Selector, raw) {
			return deny, store.ErrCNPGKindCreateAuditConflict
		}
		if len(rows[0].Observation) == 0 {
			return reply, nil
		}
		var saved cnpgKindObservationResponse
		if !decodeDatabaseOwnerPacket(rows[0].Observation, &saved) || !selector.accepts(saved, epoch, peer.auditKey, time.Now()) {
			return deny, dborderowner.ErrDenied
		}
		reply.Observation = &saved
		return reply, nil
	}
	var proof []byte
	if q.Action == "publish" {
		if !selector.accepts(*q.Observation, epoch, peer.auditKey, now) {
			return deny, dborderowner.ErrDenied
		}
		proof, err = json.Marshal(q.Observation)
		if err != nil || len(proof) > cnpgKindObservationLimit {
			return deny, dborderowner.ErrInvalid
		}
	}
	return reply, a.store.AdvanceCNPGKindCreateAudit(ctx, epochUID, store.CNPGKindCreateAuditRecord{
		Challenge: selector.Query.Challenge, ExpiresAt: selector.ExpiresAt, Selector: raw, Observation: proof,
	})
}

func (q cnpgKindCreateAuditRequest) allowed(witness bool) bool {
	switch q.Action {
	case "request", "read":
		return !witness && q.Selector != nil && q.Observation == nil
	case "pending":
		return witness && q.Selector == nil && q.Observation == nil
	case "publish":
		return witness && q.Selector != nil && q.Observation != nil
	default:
		return false
	}
}

func cnpgKindCreateAuditEpoch(epoch cnpgKindWriterFenceEpoch) dbordereffect.CNPGNativeAuditCoverageEpoch {
	return dbordereffect.CNPGNativeAuditCoverageEpoch{
		APIServer: dbordereffect.CNPGWriterGuardAPIServer{Origin: epoch.APIServer.Origin, UID: epoch.APIServer.UID,
			SPKISHA256: cnpgAuditSHA256(epoch.APIServer.SPKISHA256)},
		Namespace: dbordereffect.NamespaceTarget{ClusterID: epoch.Namespace.ClusterID, Namespace: epoch.Namespace.Name,
			NamespaceUID: epoch.Namespace.UID, Scope: dborderowner.Scope{InstallationID: epoch.Namespace.InstallationID}},
		ConfigurationSHA256: cnpgAuditSHA256(epoch.ConfigurationSHA256),
	}
}

func (q cnpgKindCreateAuditSelector) valid(epoch dbordereffect.CNPGNativeAuditCoverageEpoch, webhook string, now time.Time) bool {
	return q.Query.Create.WebhookName == webhook && epoch.AllowsCreateCutRequest(q.Query) &&
		now.Before(q.ExpiresAt) && !q.ExpiresAt.After(now.Add(10*time.Second)) &&
		q.ExpiresAt.Equal(q.ExpiresAt.Truncate(time.Microsecond))
}

func (q cnpgKindCreateAuditSelector) accepts(r cnpgKindObservationResponse, epoch dbordereffect.CNPGNativeAuditCoverageEpoch,
	key ed25519.PublicKey, now time.Time,
) bool {
	observation := r.Observation
	from := q.ExpiresAt.Add(-cnpgKindCreateAuditLifetime - time.Second)
	if r.Version != 2 || observation.Cut.Query != q.Query || observation.ConfigurationSHA256 != epoch.ConfigurationSHA256 ||
		observation.Cut.ObservedAt.Before(from) || observation.Cut.ObservedAt.After(now.Add(time.Second)) ||
		len(key) != ed25519.PublicKeySize || len(r.Signature) != ed25519.SignatureSize {
		return false
	}
	proof, err := observation.ProofBody()
	return err == nil && ed25519.Verify(key, proof, r.Signature)
}

func newCNPGKindCreateAuditClient(endpoint AssignmentDatabaseQualificationEndpoint, clientURI string) (cnpgKindCreateAuditCall, error) {
	limit := assignmentDatabaseAuditLimit
	if clientURI == qualificationCaptureTargetURI {
		limit = cnpgKindCreateAuditLimit
	}
	client, err := newCNPGKindProjectionClient(endpoint, clientURI, dbordereffect.CNPGKindCreateAuditStatePath, limit, cnpgKindCreateAuditLimit)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, req cnpgKindCreateAuditRequest) (cnpgKindCreateAuditResponse, error) {
		nonce, err := uuid.NewRandom()
		if err != nil {
			return cnpgKindCreateAuditResponse{}, dborderowner.ErrUnavailable
		}
		req.Nonce = nonce.String()
		raw, err := json.Marshal(req)
		if err != nil || !req.allowed(clientURI == qualificationCaptureTargetURI) {
			return cnpgKindCreateAuditResponse{}, dborderowner.ErrInvalid
		}
		body, status, err := client.PostStatus(ctx, raw)
		if status == http.StatusConflict {
			return cnpgKindCreateAuditResponse{}, store.ErrCNPGKindCreateAuditConflict
		}
		var reply cnpgKindCreateAuditResponse
		if err != nil || status != http.StatusOK || !decodeDatabaseOwnerPacket(body, &reply) || reply.Nonce != req.Nonce {
			return cnpgKindCreateAuditResponse{}, dborderowner.ErrUnavailable
		}
		return reply, nil
	}, nil
}

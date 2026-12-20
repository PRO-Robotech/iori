// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	cnpgKindQualificationLifetime   = 8 * time.Second
	cnpgKindQualificationProofLimit = 3 << 20
	cnpgKindQualificationStateLimit = cnpgKindQualificationProofLimit + (32 << 10)
)

type cnpgKindQualificationSelector struct {
	Request   dbordereffect.CNPGQualificationRequest `json:"request"`
	ExpiresAt time.Time                              `json:"expiresAt"`
}

type cnpgKindQualificationStateRequest struct {
	Action   string                                        `json:"action"`
	Nonce    string                                        `json:"nonce"`
	Selector *cnpgKindQualificationSelector                `json:"selector,omitempty"`
	Claim    string                                        `json:"claim,omitempty"`
	Capture  *dbordereffect.SignedCNPGQualificationCapture `json:"capture,omitempty"`
}

type cnpgKindQualificationStateResponse struct {
	Nonce   string                                        `json:"nonce"`
	Pending []cnpgKindQualificationSelector               `json:"pending,omitempty"`
	Capture *dbordereffect.SignedCNPGQualificationCapture `json:"capture,omitempty"`
}

type cnpgKindQualificationCall func(context.Context, cnpgKindQualificationStateRequest) (cnpgKindQualificationStateResponse, error)

type cnpgKindQualificationRepository interface {
	ReadCNPGKindQualificationCapture(context.Context, string, string) ([]store.CNPGKindQualificationCaptureRecord, error)
	AdvanceCNPGKindQualificationCapture(context.Context, string, store.CNPGKindQualificationCaptureRecord) error
}

type cnpgKindQualificationAuthority struct {
	peers *cnpgKindWriterFenceAuthority
	store cnpgKindQualificationRepository
	slots chan struct{}
}

func (a cnpgKindQualificationAuthority) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	auth := a.peers.beginStateRequest(w, r, dbordereffect.CNPGKindQualificationStatePath, cnpgKindCaptureCaller, a.slots)
	if auth == nil {
		return
	}
	defer auth.release()
	var request cnpgKindQualificationStateRequest
	limit := int64(assignmentDatabaseAuditLimit)
	if auth.witness {
		limit = cnpgKindQualificationStateLimit
	}
	if !readBoundedCNPGNativeAuditPacket(w, r.WithContext(auth.ctx), &request, limit) {
		return
	}
	reply, err := a.exchange(auth.ctx, auth.peer, auth.witness, request)
	if err != nil {
		w.WriteHeader(cnpgProjectionStateError(err, store.ErrCNPGKindQualificationConflict))
		return
	}
	var deadline time.Time
	if request.Selector != nil {
		deadline = request.Selector.ExpiresAt
	}
	a.peers.writeStateResponse(w, r.TLS, auth, reply, cnpgKindQualificationStateLimit, deadline)
}

func (a cnpgKindQualificationAuthority) exchange(ctx context.Context, peer cnpgGuardStatePeer, witness bool, request cnpgKindQualificationStateRequest) (cnpgKindQualificationStateResponse, error) {
	var empty cnpgKindQualificationStateResponse
	if !jwsv1.ValidJTI(request.Nonce) || !request.allowed(witness) {
		return empty, dborderowner.ErrDenied
	}
	reply := cnpgKindQualificationStateResponse{Nonce: request.Nonce}
	epoch, qualifier := a.peers.profile.AuditEpochUID, a.peers.profile.QualifierUID
	if request.Action == "pending" {
		rows, err := a.store.ReadCNPGKindQualificationCapture(ctx, epoch, "")
		if err != nil {
			return empty, err
		}
		for _, row := range rows {
			var selector cnpgKindQualificationSelector
			if decodeDatabaseOwnerPacket(row.Request, &selector) && selector.Request.Nonce == row.Nonce &&
				selector.ExpiresAt.Equal(row.ExpiresAt) && selector.valid(peer.epoch.Namespace, qualifier, time.Now()) {
				reply.Pending = append(reply.Pending, selector)
			}
		}
		return reply, nil
	}
	selector := *request.Selector
	if !selector.valid(peer.epoch.Namespace, qualifier, time.Now()) || selector.Request.Nonce == request.Nonce ||
		selector.Request.Nonce == request.Claim || request.Claim == request.Nonce {
		return empty, dborderowner.ErrDenied
	}
	body, err := json.Marshal(selector)
	if err != nil || len(body) > assignmentDatabaseAuditLimit {
		return empty, dborderowner.ErrInvalid
	}
	if request.Action == "read" {
		rows, err := a.store.ReadCNPGKindQualificationCapture(ctx, epoch, selector.Request.Nonce)
		if err != nil {
			return empty, err
		}
		if len(rows) != 1 || rows[0].Nonce != selector.Request.Nonce || !rows[0].ExpiresAt.Equal(selector.ExpiresAt) ||
			!bytes.Equal(rows[0].Request, body) {
			return empty, store.ErrCNPGKindQualificationConflict
		}
		if len(rows[0].Capture) == 0 {
			return reply, nil
		}
		var capture dbordereffect.SignedCNPGQualificationCapture
		if !decodeDatabaseOwnerPacket(rows[0].Capture, &capture) || !selector.accepts(capture, peer.captureKey, time.Now()) {
			return empty, dborderowner.ErrDenied
		}
		reply.Capture = &capture
		return reply, nil
	}
	var proof []byte
	if request.Action == "publish" {
		if !selector.accepts(*request.Capture, peer.captureKey, time.Now()) {
			return empty, dborderowner.ErrDenied
		}
		proof, err = json.Marshal(request.Capture)
		if err != nil || len(proof) > cnpgKindQualificationProofLimit {
			return empty, dborderowner.ErrInvalid
		}
	}
	return reply, a.store.AdvanceCNPGKindQualificationCapture(ctx, epoch, store.CNPGKindQualificationCaptureRecord{
		Nonce: selector.Request.Nonce, ExpiresAt: selector.ExpiresAt, Request: body, Claim: request.Claim, Capture: proof,
	})
}

func (q cnpgKindQualificationStateRequest) allowed(witness bool) bool {
	switch q.Action {
	case "request", "read":
		return !witness && q.Selector != nil && q.Claim == "" && q.Capture == nil
	case "pending":
		return witness && q.Selector == nil && q.Claim == "" && q.Capture == nil
	case "claim":
		return witness && q.Selector != nil && jwsv1.ValidJTI(q.Claim) && q.Capture == nil
	case "publish":
		return witness && q.Selector != nil && jwsv1.ValidJTI(q.Claim) && q.Capture != nil
	default:
		return false
	}
}

func (q cnpgKindQualificationSelector) valid(scope cnpgAuditNamespaceFile, qualifier string, now time.Time) bool {
	request, target := q.Request, q.Request.Target.NamespaceTarget
	return validCNPGQualificationOrder(scope.InstallationID, request.Order) && request.RequestURI() != "" &&
		target.Namespace == scope.Name && target.NamespaceUID == scope.UID && target.ClusterID == scope.ClusterID &&
		request.Actor == (dbordereffect.WriterIdentity{Username: "system:serviceaccount:prt-cnpg:iori-cnpg-qualification-capture", UID: qualifier}) &&
		workloaddelivery.ValidMaterialDigest(request.ProfileDigest) && workloaddelivery.ValidMaterialDigest(request.StateDigest) &&
		workloaddelivery.ValidMaterialDigest(request.DraftDigest) && workloaddelivery.ValidMaterialDigest(request.RequestDigest) &&
		now.Before(q.ExpiresAt) && !q.ExpiresAt.After(now.Add(10*time.Second)) && q.ExpiresAt.Equal(q.ExpiresAt.Truncate(time.Microsecond))
}

func (q cnpgKindQualificationSelector) accepts(result dbordereffect.SignedCNPGQualificationCapture, key ed25519.PublicKey, now time.Time) bool {
	capture := result.Capture
	if len(key) != ed25519.PublicKeySize || capture.Request != q.Request || capture.Status != http.StatusCreated ||
		!jwsv1.ValidJTI(capture.AuditID) || capture.AuditID == q.Request.Nonce ||
		capture.StartedAt.Before(q.ExpiresAt.Add(-cnpgKindQualificationLifetime-time.Second)) || capture.FinishedAt.Before(capture.StartedAt) ||
		capture.FinishedAt.After(now.Add(time.Second)) || len(result.Signature) != ed25519.SignatureSize {
		return false
	}
	message, err := dbordereffect.CNPGQualificationCaptureMessage(capture)
	return err == nil && ed25519.Verify(key, message, result.Signature)
}

func newCNPGKindQualificationClient(endpoint AssignmentDatabaseQualificationEndpoint, uri string) (cnpgKindQualificationCall, error) {
	limit := assignmentDatabaseAuditLimit
	if uri == qualificationCaptureTargetURI {
		limit = cnpgKindQualificationStateLimit
	}
	client, err := newCNPGKindProjectionClient(endpoint, uri, dbordereffect.CNPGKindQualificationStatePath, limit, cnpgKindQualificationStateLimit)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, request cnpgKindQualificationStateRequest) (cnpgKindQualificationStateResponse, error) {
		var empty cnpgKindQualificationStateResponse
		nonce, err := uuid.NewRandom()
		if err != nil {
			return empty, dborderowner.ErrUnavailable
		}
		request.Nonce = nonce.String()
		body, err := json.Marshal(request)
		if err != nil || !request.allowed(uri == qualificationCaptureTargetURI) {
			return empty, dborderowner.ErrInvalid
		}
		raw, status, err := client.PostStatus(ctx, body)
		if status == http.StatusConflict {
			return empty, store.ErrCNPGKindQualificationConflict
		}
		var reply cnpgKindQualificationStateResponse
		if err != nil || status != http.StatusOK || !decodeDatabaseOwnerPacket(raw, &reply) || reply.Nonce != request.Nonce {
			return empty, dborderowner.ErrUnavailable
		}
		return reply, nil
	}, nil
}

func readCNPGKindQualificationCapture(ctx context.Context, call cnpgKindQualificationCall, request dbordereffect.CNPGQualificationRequest) (dbordereffect.SignedCNPGQualificationCapture, error) {
	var empty dbordereffect.SignedCNPGQualificationCapture
	deadline := time.Now().Add(cnpgKindQualificationLifetime).UTC().Truncate(time.Microsecond)
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	packet := cnpgKindQualificationStateRequest{Action: "request", Selector: &cnpgKindQualificationSelector{Request: request, ExpiresAt: deadline}}
	for ctx.Err() == nil {
		_, err := call(ctx, packet)
		if err == nil {
			break
		}
		if errors.Is(err, store.ErrCNPGKindQualificationConflict) || !waitCNPGGuard(ctx, cnpgKindGuardPoll) {
			return empty, dborderowner.ErrUnavailable
		}
	}
	packet.Action = "read"
	for ctx.Err() == nil {
		reply, err := call(ctx, packet)
		if err == nil && reply.Capture != nil {
			if len(reply.Pending) != 0 || reply.Capture.Capture.Request != request {
				return empty, dborderowner.ErrDenied
			}
			return *reply.Capture, nil
		}
		if errors.Is(err, store.ErrCNPGKindQualificationConflict) || !waitCNPGGuard(ctx, cnpgKindGuardPoll) {
			break
		}
	}
	return empty, dborderowner.ErrUnavailable
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	cnpgKindQualificationLifetime   = 8 * time.Second
	cnpgKindQualificationProofLimit = 3 << 20
	cnpgKindQualificationStateLimit = cnpgKindQualificationProofLimit + (32 << 10)
)

type cnpgKindQualificationSelector struct {
	Request   dbordereffect.CNPGQualificationRequest `json:"request,omitzero"`
	Metadata  *cnpgKindTLSMetadataQuery              `json:"metadata,omitempty"`
	Material  *cnpgKindMaterialQuery                 `json:"material,omitempty"`
	ExpiresAt time.Time                              `json:"expiresAt"`
}

type cnpgKindQualificationStateRequest struct {
	Profile  *dbordereffect.NamespaceTarget                `json:"profile,omitempty"`
	Action   string                                        `json:"action"`
	Nonce    string                                        `json:"nonce"`
	Selector *cnpgKindQualificationSelector                `json:"selector,omitempty"`
	Claim    string                                        `json:"claim,omitempty"`
	Capture  *dbordereffect.SignedCNPGQualificationCapture `json:"capture,omitempty"`
	Metadata *cnpgKindTLSMetadataProof                     `json:"metadata,omitempty"`
	Material *cnpgKindMaterialEvidence                     `json:"material,omitempty"`
}

type cnpgKindQualificationStateResponse struct {
	Profile  *cnpgProfilePublication                       `json:"profile,omitempty"`
	Nonce    string                                        `json:"nonce"`
	Pending  []cnpgKindQualificationSelector               `json:"pending,omitempty"`
	Capture  *dbordereffect.SignedCNPGQualificationCapture `json:"capture,omitempty"`
	Metadata *cnpgKindTLSMetadataProof                     `json:"metadata,omitempty"`
	Material *cnpgKindMaterialEvidence                     `json:"material,omitempty"`
}

func (r cnpgKindQualificationStateResponse) hasProof() bool {
	return r.Capture != nil || r.Metadata != nil || r.Material != nil || r.Profile != nil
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
	callerURI := cnpgKindCaptureCaller
	if r.TLS != nil && len(r.TLS.PeerCertificates) != 0 && ownerhttp.MatchesPeerURI(r.TLS.PeerCertificates[0], cnpgKindReaderURI) {
		callerURI = cnpgKindReaderURI
	}
	auth := a.peers.beginStateRequest(w, r, dbordereffect.CNPGKindQualificationStatePath, callerURI, a.slots)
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
	reply, err := a.exchange(auth.ctx, auth.peer, auth.witness, callerURI, request)
	if err != nil {
		w.WriteHeader(cnpgProjectionStateError(err, store.ErrCNPGKindQualificationConflict))
		return
	}
	var deadline time.Time
	if request.Selector != nil {
		deadline = request.Selector.ExpiresAt
	} else if reply.Profile != nil {
		deadline = reply.Profile.ValidUntil
	}
	a.peers.writeStateResponse(w, r.TLS, auth, reply, cnpgKindQualificationStateLimit, deadline)
}

func (a cnpgKindQualificationAuthority) exchange(ctx context.Context, peer cnpgGuardStatePeer, witness bool, callerURI string, request cnpgKindQualificationStateRequest) (cnpgKindQualificationStateResponse, error) {
	var empty cnpgKindQualificationStateResponse
	if !jwsv1.ValidJTI(request.Nonce) || !request.allowed(witness) {
		return empty, dborderowner.ErrDenied
	}
	if request.Action == "profile" {
		return a.installedProfile(ctx, peer, callerURI, request)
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
			if decodeDatabaseOwnerPacket(row.Request, &selector) && selector.nonce() == row.Nonce &&
				selector.ExpiresAt.Equal(row.ExpiresAt) && selector.valid(peer.epoch.Namespace, qualifier, time.Now()) {
				reply.Pending = append(reply.Pending, selector)
			}
		}
		return reply, nil
	}
	selector := *request.Selector
	nonce := selector.nonce()
	if selector.Material != nil && selector.Material.Published != nil && !a.peers.profile.MigrationBroker {
		return empty, dborderowner.ErrDenied
	}
	if !witness && !selector.requestedBy(callerURI) {
		return empty, dborderowner.ErrDenied
	}
	if !selector.valid(peer.epoch.Namespace, qualifier, time.Now()) || nonce == request.Nonce ||
		nonce == request.Claim || request.Claim == request.Nonce {
		return empty, dborderowner.ErrDenied
	}
	body, err := json.Marshal(selector)
	if err != nil || len(body) > assignmentDatabaseAuditLimit {
		return empty, dborderowner.ErrInvalid
	}
	if request.Action == "read" {
		rows, err := a.store.ReadCNPGKindQualificationCapture(ctx, epoch, nonce)
		if err != nil {
			return empty, err
		}
		if len(rows) != 1 || rows[0].Nonce != nonce || !rows[0].ExpiresAt.Equal(selector.ExpiresAt) ||
			!bytes.Equal(rows[0].Request, body) {
			return empty, store.ErrCNPGKindQualificationConflict
		}
		if len(rows[0].Capture) == 0 {
			return reply, nil
		}
		if selector.Material != nil {
			var proof cnpgKindMaterialEvidence
			if !decodeDatabaseOwnerPacket(rows[0].Capture, &proof) || !selector.acceptsMaterial(proof, peer.captureKey, qualifier, time.Now()) {
				return empty, dborderowner.ErrDenied
			}
			reply.Material = &proof
			return reply, nil
		}
		if selector.Metadata != nil {
			var metadata cnpgKindTLSMetadataProof
			if !decodeDatabaseOwnerPacket(rows[0].Capture, &metadata) || !selector.acceptsMetadata(metadata, peer.captureKey, time.Now()) {
				return empty, dborderowner.ErrDenied
			}
			reply.Metadata = &metadata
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
		switch {
		case request.Material != nil && selector.acceptsMaterial(*request.Material, peer.captureKey, qualifier, time.Now()):
			proof, err = json.Marshal(request.Material)
		case request.Metadata != nil && selector.acceptsMetadata(*request.Metadata, peer.captureKey, time.Now()):
			proof, err = json.Marshal(request.Metadata)
		case selector.Metadata == nil && selector.Material == nil && request.Capture != nil && selector.accepts(*request.Capture, peer.captureKey, time.Now()):
			proof, err = json.Marshal(request.Capture)
		default:
			return empty, dborderowner.ErrDenied
		}
		if err != nil || len(proof) > cnpgKindQualificationProofLimit {
			return empty, dborderowner.ErrInvalid
		}
	}
	return reply, a.store.AdvanceCNPGKindQualificationCapture(ctx, epoch, store.CNPGKindQualificationCaptureRecord{
		Nonce: nonce, ExpiresAt: selector.ExpiresAt, Request: body, Claim: request.Claim, Capture: proof,
	})
}

func (q cnpgKindQualificationStateRequest) allowed(witness bool) bool {
	noProof := q.Capture == nil && q.Metadata == nil && q.Material == nil
	if q.Profile != nil || q.Action == "profile" {
		return q.Profile != nil && q.Action == "profile" && !witness && noProof && q.Claim == "" && q.Selector == nil
	}
	switch q.Action {
	case "request", "read":
		return !witness && q.Selector != nil && q.Claim == "" && noProof
	case "pending":
		return witness && q.Selector == nil && q.Claim == "" && noProof
	case "claim":
		return witness && q.Selector != nil && jwsv1.ValidJTI(q.Claim) && noProof
	case "publish":
		if !witness || q.Selector == nil || !jwsv1.ValidJTI(q.Claim) {
			return false
		}
		switch {
		case q.Selector.Material != nil:
			return q.Material != nil && q.Metadata == nil && q.Capture == nil
		case q.Selector.Metadata != nil:
			return q.Material == nil && q.Metadata != nil && q.Capture == nil
		default:
			return q.Material == nil && q.Metadata == nil && q.Capture != nil
		}
	default:
		return false
	}
}

func (q cnpgKindQualificationSelector) requestedBy(callerURI string) bool {
	switch {
	case q.Material != nil:
		return callerURI == cnpgKindReaderURI
	case q.Metadata != nil:
		return callerURI == q.Metadata.Caller
	default:
		return callerURI == cnpgKindCaptureCaller
	}
}

func (q cnpgKindQualificationSelector) valid(scope cnpgAuditNamespaceFile, qualifier string, now time.Time) bool {
	if !now.Before(q.ExpiresAt) || q.ExpiresAt.After(now.Add(10*time.Second)) || !q.ExpiresAt.Equal(q.ExpiresAt.Truncate(time.Microsecond)) {
		return false
	}
	if q.Material != nil {
		return q.Metadata == nil && q.Request == (dbordereffect.CNPGQualificationRequest{}) && q.Material.valid(scope)
	}
	if q.Metadata != nil {
		return q.Request == (dbordereffect.CNPGQualificationRequest{}) && q.Metadata.valid(scope)
	}
	request, target := q.Request, q.Request.Target.NamespaceTarget
	return validCNPGQualificationOrder(scope.InstallationID, request.Order) && request.RequestURI() != "" &&
		target.Namespace == scope.Name && target.NamespaceUID == scope.UID && target.ClusterID == scope.ClusterID &&
		request.Actor == (dbordereffect.WriterIdentity{Username: "system:serviceaccount:prt-cnpg:iori-cnpg-qualification-capture", UID: qualifier}) &&
		workloaddelivery.ValidMaterialDigest(request.ProfileDigest) && workloaddelivery.ValidMaterialDigest(request.StateDigest) &&
		workloaddelivery.ValidMaterialDigest(request.DraftDigest) && workloaddelivery.ValidMaterialDigest(request.RequestDigest)
}

func (q cnpgKindQualificationSelector) nonce() string {
	if q.Material != nil {
		return q.Material.Challenge
	}
	if q.Metadata != nil {
		_, _, nonce := q.Metadata.scope()
		return nonce
	}
	return q.Request.Nonce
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
		if err != nil || status != http.StatusOK || !decodeDatabaseOwnerPacket(raw, &reply) || reply.Nonce != request.Nonce ||
			(reply.Profile != nil) != (request.Action == "profile") {
			return empty, dborderowner.ErrUnavailable
		}
		return reply, nil
	}, nil
}

func deferredCNPGKindQualificationClient(owner ReadOwner, uri string, getPin func(context.Context) (string, error),
	reserved ...[sha256.Size]byte,
) cnpgKindQualificationCall {
	var mu sync.Mutex
	var client cnpgKindQualificationCall
	var admitted string
	open := func(pin string) (cnpgKindQualificationCall, error) {
		mu.Lock()
		defer mu.Unlock()
		if client == nil || admitted != pin {
			pinValue, err := ownerFingerprint(pin)
			if err != nil || pinValue == ([sha256.Size]byte{}) || slices.Contains(reserved, pinValue) {
				return nil, dborderowner.ErrDenied
			}
			current, err := newCNPGKindQualificationClient(AssignmentDatabaseQualificationEndpoint{Owner: owner, PeerSPKISHA256: pin}, uri)
			if err != nil {
				return nil, err
			}
			admitted, client = pin, current
		}
		return client, nil
	}
	return func(ctx context.Context, request cnpgKindQualificationStateRequest) (cnpgKindQualificationStateResponse, error) {
		var empty cnpgKindQualificationStateResponse
		if getPin == nil || ctx == nil || ctx.Err() != nil {
			return empty, dborderowner.ErrUnavailable
		}
		pin, err := getPin(ctx)
		if err != nil {
			return empty, err
		}
		current, err := open(pin)
		if err != nil {
			return empty, err
		}
		reply, err := current(ctx, request)
		if err != nil {
			return empty, err
		}
		confirmed, err := getPin(ctx)
		if err != nil || confirmed != pin || ctx.Err() != nil {
			return empty, dborderowner.ErrDenied
		}
		return reply, nil
	}
}

func readCNPGKindQualificationCapture(ctx context.Context, call cnpgKindQualificationCall, request dbordereffect.CNPGQualificationRequest) (dbordereffect.SignedCNPGQualificationCapture, error) {
	var empty dbordereffect.SignedCNPGQualificationCapture
	deadline := time.Now().Add(cnpgKindQualificationLifetime).UTC().Truncate(time.Microsecond)
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	selector := cnpgKindQualificationSelector{Request: request, ExpiresAt: deadline}
	response, err := readCNPGKindQualificationResponse(ctx, call, &selector)
	if err != nil {
		return empty, err
	}
	if response.Capture == nil || response.Metadata != nil || response.Material != nil || response.Capture.Capture.Request != request {
		return empty, dborderowner.ErrDenied
	}
	return *response.Capture, nil
}

func readCNPGKindQualificationResponse(ctx context.Context, client cnpgKindQualificationCall, selector *cnpgKindQualificationSelector) (cnpgKindQualificationStateResponse, error) {
	var empty cnpgKindQualificationStateResponse
	packet := cnpgKindQualificationStateRequest{Action: "request", Selector: selector}
	for ctx.Err() == nil {
		_, err := client(ctx, packet)
		if err == nil {
			break
		}
		if errors.Is(err, store.ErrCNPGKindQualificationConflict) || !waitCNPGGuard(ctx, cnpgKindGuardPoll) {
			return empty, dborderowner.ErrUnavailable
		}
	}
	packet.Action = "read"
	for ctx.Err() == nil {
		reply, err := client(ctx, packet)
		if err == nil && reply.hasProof() {
			if len(reply.Pending) != 0 || ctx.Err() != nil {
				return empty, dborderowner.ErrDenied
			}
			return reply, nil
		}
		if errors.Is(err, store.ErrCNPGKindQualificationConflict) || !waitCNPGGuard(ctx, cnpgKindGuardPoll) {
			break
		}
	}
	return empty, dborderowner.ErrUnavailable
}

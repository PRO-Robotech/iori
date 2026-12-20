// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/PRO-Robotech/corelib/httpbody"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const (
	AssignmentDatabaseQualificationIssuePath   = "/internal/iori/v1/database-qualification:issue"
	AssignmentDatabaseQualificationCapturePath = "/internal/iori/v1/database-qualification:capture"

	qualificationIssueRequestLimit   = 8 << 10
	qualificationCaptureRequestLimit = 2 << 20
	qualificationMaxTimeout          = 2 * time.Minute
)

// AssignmentDatabaseQualificationPeer pins an existing private listener's
// client certificate for one qualification route.
type AssignmentDatabaseQualificationPeer struct {
	URI        string
	SPKISHA256 [sha256.Size]byte
}

type qualificationIssueRequest struct {
	Version int                      `json:"version"`
	Order   dborderowner.EffectOrder `json:"order"`
}

type qualificationCaptureRequest struct {
	Version int                                    `json:"version"`
	Request dbordereffect.CNPGQualificationRequest `json:"request"`
	Draft   []byte                                 `json:"draft"`
}

// AssignmentDatabaseQualificationClient requests qualification by exact order
// coordinates. The recipient independently reads the accepted order over WAL.
type AssignmentDatabaseQualificationClient struct {
	installation string
	approvalKey  ed25519.PublicKey
	transport    *ownerhttp.Client
}

func NewAssignmentDatabaseQualificationClient(installation string, key ed25519.PublicKey,
	cfg ownerhttp.Config,
) (*AssignmentDatabaseQualificationClient, error) {
	transport, err := newQualificationTransport(installation, key, cfg, AssignmentDatabaseQualificationIssuePath, qualificationIssueRequestLimit)
	if err != nil {
		return nil, err
	}
	return &AssignmentDatabaseQualificationClient{installation, bytes.Clone(key), transport}, nil
}

func (c *AssignmentDatabaseQualificationClient) Issue(ctx context.Context,
	order dborderowner.EffectOrder,
) (dbordereffect.CNPGQualifiedOrderApproval, error) {
	var none dbordereffect.CNPGQualifiedOrderApproval
	if c == nil || !validCNPGQualificationOrder(c.installation, order) {
		return none, dborderowner.ErrDenied
	}
	raw, err := postQualification(ctx, c.transport, qualificationIssueRequest{Version: 1, Order: order})
	if err != nil {
		return none, err
	}
	defer clear(raw)
	result, err := dbordereffect.DecodeCNPGQualifiedOrderApproval(raw)
	if err != nil {
		return none, dborderowner.ErrDenied
	}
	accepted := result.State.Accepted
	if result.Approval.Order != order || result.State.Namespace.Scope != order.Key.Scope ||
		accepted.Key != order.Key || accepted.AttemptID != order.AttemptID || accepted.DecisionID != order.DecisionID ||
		result.State.Current != accepted.Admission {
		return none, dborderowner.ErrDenied
	}
	message, err := dbordereffect.CNPGOrderPlanApprovalMessage(result.Approval)
	if err != nil || !ed25519.Verify(c.approvalKey, message, result.ApprovalSignature) {
		return none, dborderowner.ErrDenied
	}
	if ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	return result, nil
}

// AssignmentDatabaseQualificationCaptureClient calls the separately enrolled
// native dry-run collector and verifies its signature with the pinned key.
type AssignmentDatabaseQualificationCaptureClient struct {
	installation  string
	key           ed25519.PublicKey
	serverPeer    AssignmentDatabaseQualificationPeer
	transport     *ownerhttp.Client
	readInstalled func(context.Context, dbordereffect.CNPGQualificationRequest) (dbordereffect.SignedCNPGQualificationCapture, error)
}

func NewAssignmentDatabaseQualificationCaptureClient(installation string, key ed25519.PublicKey,
	cfg ownerhttp.Config,
) (*AssignmentDatabaseQualificationCaptureClient, error) {
	transport, err := newQualificationTransport(installation, key, cfg, AssignmentDatabaseQualificationCapturePath, qualificationCaptureRequestLimit)
	if err != nil {
		return nil, err
	}
	peer := AssignmentDatabaseQualificationPeer{URI: cfg.PeerURI, SPKISHA256: cfg.PeerSPKISHA256}
	return &AssignmentDatabaseQualificationCaptureClient{installation: installation, key: bytes.Clone(key), serverPeer: peer, transport: transport}, nil
}

func (c *AssignmentDatabaseQualificationCaptureClient) Capture(ctx context.Context,
	request dbordereffect.CNPGQualificationRequest, object []byte,
) (dbordereffect.SignedCNPGQualificationCapture, error) {
	var none dbordereffect.SignedCNPGQualificationCapture
	if c == nil || !validCNPGQualificationOrder(c.installation, request.Order) || request.RequestURI() == "" || len(object) == 0 {
		return none, dborderowner.ErrDenied
	}
	var result dbordereffect.SignedCNPGQualificationCapture
	if c.readInstalled != nil {
		var err error
		result, err = c.readInstalled(ctx, request)
		if err != nil {
			return none, err
		}
	} else {
		raw, err := postQualification(ctx, c.transport, qualificationCaptureRequest{Version: 1, Request: request, Draft: object})
		if err != nil {
			return none, err
		}
		defer clear(raw)
		if !decodeDatabaseOwnerPacket(raw, &result) {
			return none, dborderowner.ErrDenied
		}
	}
	if result.Capture.Request != request {
		return none, dborderowner.ErrDenied
	}
	message, err := dbordereffect.CNPGQualificationCaptureMessage(result.Capture)
	if err != nil || !ed25519.Verify(c.key, message, result.Signature) {
		return none, dborderowner.ErrDenied
	}
	if ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	return result, nil
}

func validCNPGQualificationOrder(installation string, order dborderowner.EffectOrder) bool {
	return order.Key.Scope.InstallationID == installation && validDatabaseMetadataScope(order.Key.Scope) &&
		databaseidentity.ValidRequestID(order.Key.RequestID) && jwsv1.ValidJTI(order.AttemptID) && jwsv1.ValidJTI(order.DecisionID)
}

func qualificationKeyPin(key ed25519.PublicKey) ([sha256.Size]byte, error) {
	if len(key) != ed25519.PublicKeySize || ([ed25519.PublicKeySize]byte)(key) == ([ed25519.PublicKeySize]byte{}) {
		return [sha256.Size]byte{}, dborderowner.ErrInvalid
	}
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return [sha256.Size]byte{}, dborderowner.ErrInvalid
	}
	return sha256.Sum256(der), nil
}

func newQualificationTransport(installation string, key ed25519.PublicKey, cfg ownerhttp.Config, path string, limit int) (*ownerhttp.Client, error) {
	pin, err := qualificationKeyPin(key)
	if err != nil || !jwsv1.ValidID(installation) || cfg.PeerSPKISHA256 == ([sha256.Size]byte{}) ||
		cfg.Timeout <= 0 || cfg.Timeout > qualificationMaxTimeout || (cfg.Path != "" && cfg.Path != path) ||
		len(cfg.ClientCertificate.Certificate) == 0 {
		return nil, dborderowner.ErrInvalid
	}
	leaf, err := x509.ParseCertificate(cfg.ClientCertificate.Certificate[0])
	if err != nil || pin == cfg.PeerSPKISHA256 || ownerhttp.MatchesPeerURI(leaf, cfg.PeerURI) {
		return nil, dborderowner.ErrDenied
	}
	clientPin := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	if clientPin == pin || clientPin == cfg.PeerSPKISHA256 {
		return nil, dborderowner.ErrDenied
	}
	cfg.Path, cfg.RequestLimit, cfg.ResponseLimit = path, limit, dbordereffect.MaxCNPGQualificationEvidenceSize
	cfg.MinTLSVersion, cfg.CancelDialWithRequest = tls.VersionTLS13, true
	return ownerhttp.New(cfg)
}

func postQualification(ctx context.Context, transport *ownerhttp.Client, request any) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	raw, err := json.Marshal(request)
	if err != nil {
		return nil, dborderowner.ErrInvalid
	}
	defer clear(raw)
	reply, status, err := transport.PostStatus(ctx, raw)
	if err != nil || ctx.Err() != nil {
		clear(reply)
		return nil, dborderowner.ErrUnavailable
	}
	switch status {
	case http.StatusOK:
		return reply, nil
	case http.StatusBadRequest:
		return nil, dborderowner.ErrInvalid
	case http.StatusForbidden:
		return nil, dborderowner.ErrDenied
	default:
		return nil, dborderowner.ErrUnavailable
	}
}

func qualificationOwnerHandler(path string, limit int, budget time.Duration, caller AssignmentDatabaseQualificationPeer,
	run func(context.Context, []byte) ([]byte, error),
) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.RequestURI != path || r.URL.RequestURI() != path {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if !databaseOwnerPeerIdentity(caller.URI, caller.SPKISHA256, r.TLS) || !ownerhttp.PeerValidAt(*r.TLS, time.Now()) ||
			len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Cookie")) != 0 || len(r.Header.Values("X-Vault-Token")) != 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 ||
			len(r.Header.Values("Content-Encoding")) != 0 {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		if r.ContentLength <= 0 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if httpbody.Cap(w, r, int64(limit)) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		deadline := time.Now().Add(budget)
		if expiry := r.TLS.PeerCertificates[0].NotAfter; expiry.Before(deadline) {
			deadline = expiry
		}
		ctx, cancel := context.WithDeadline(r.Context(), deadline)
		defer cancel()
		deadline, _ = ctx.Deadline()
		controller := http.NewResponseController(w)
		_ = controller.SetReadDeadline(deadline)
		_ = controller.SetWriteDeadline(deadline)
		raw, err := io.ReadAll(r.Body)
		defer clear(raw)
		if err != nil || int64(len(raw)) != r.ContentLength {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reply, err := run(ctx, raw)
		defer clear(reply)
		switch {
		case ctx.Err() != nil || !ownerhttp.PeerValidAt(*r.TLS, time.Now()):
			w.WriteHeader(http.StatusServiceUnavailable)
		case errors.Is(err, dborderowner.ErrInvalid):
			w.WriteHeader(http.StatusBadRequest)
		case errors.Is(err, dborderowner.ErrDenied):
			w.WriteHeader(http.StatusForbidden)
		case err != nil || len(reply) == 0 || len(reply) > dbordereffect.MaxCNPGQualificationEvidenceSize:
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(reply)
		}
	})
}

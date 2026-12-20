// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

// CNPGQualificationAuditQuery selects evidence for one native POST. AuditID
// is the kube-apiserver response header. RequestURI includes the independently
// selected nonce, allowing the reader to include conflicting Audit-IDs. The
// window includes up to three seconds of clock skew on each end.
type CNPGQualificationAuditQuery struct {
	Target     CreateTarget
	RequestURI string
	AuditID    string
	StartedAt  time.Time
	FinishedAt time.Time
}

// CNPGQualificationAuditBatch joins complete audit candidates with the actual
// namespace lifetime and Kubernetes cluster enrolled for the audit source.
type CNPGQualificationAuditBatch struct {
	Namespace NamespaceTarget
	Events    [][]byte
}

// ReadCNPGQualificationAudit reads authenticated kube-apiserver audit output
// from a separately enrolled source. Return every ResponseComplete candidate
// matching either AuditID or the nonce-bearing field manager in the request
// window, including denied and conflicting requests. Wait for complete coverage
// of the window or return an error on gaps, truncation, or uncertainty. Use
// RequestResponse audit with omitManagedFields disabled for these requests.
type ReadCNPGQualificationAudit func(context.Context, CNPGQualificationAuditQuery) (CNPGQualificationAuditBatch, error)

// CNPGQualificationCollectorConfig belongs to the protected capture service.
// Origin and CAFile pin the enrolled kube-apiserver authority. Credentials
// returns the original short-lived bearer for the exact enrolled qualification
// ServiceAccount. ReadState independently reads the current WAL-confirmed order
// and live admission enrollment. ReadAudit authenticates the enrolled audit
// source. These ports must be installed by the capture service, outside caller
// control. Keep SigningKey separate from the order approval signer.
type CNPGQualificationCollectorConfig struct {
	Origin           string
	CAFile           string
	RootCAs          *x509.CertPool
	ServerSPKISHA256 [sha256.Size]byte
	Timeout          time.Duration
	Renderer         *CNPGOrderPlanRenderer
	Actor            WriterIdentity
	SigningKey       ed25519.PrivateKey
	ReadState        ReadCNPGQualificationState
	Credentials      CNPGCreateCredential
	ReadAudit        ReadCNPGQualificationAudit
}

type CNPGQualificationCollector struct {
	origin      string
	client      *http.Client
	timeout     time.Duration
	verifier    cnpgQualificationVerifier
	signingKey  ed25519.PrivateKey
	credentials CNPGCreateCredential
	readAudit   ReadCNPGQualificationAudit
}

func NewCNPGQualificationCollector(cfg CNPGQualificationCollectorConfig) (*CNPGQualificationCollector, error) {
	if cfg.CAFile == "" || cfg.Timeout <= 0 || cfg.Timeout > 30*time.Second || cfg.Credentials == nil || cfg.ReadAudit == nil ||
		!validIssuanceSigningKey(cfg.SigningKey) {
		return nil, dborderowner.ErrInvalid
	}
	verifier, err := newCNPGQualificationVerifier(cfg.Renderer, cfg.Actor, cfg.SigningKey.Public().(ed25519.PublicKey), cfg.ReadState)
	if err != nil {
		return nil, err
	}
	origin, err := ioriclient.NormalizeOrigin(cfg.Origin)
	if err != nil {
		return nil, dborderowner.ErrInvalid
	}
	var transport *http.Transport
	if cfg.RootCAs != nil || cfg.ServerSPKISHA256 != ([sha256.Size]byte{}) {
		transport, err = NewCNPGKubernetesTransport(cfg.CAFile, cfg.RootCAs, cfg.ServerSPKISHA256)
	} else {
		transport, err = ioriclient.NewSingleExchangeTransport(cfg.CAFile)
	}
	if err != nil {
		return nil, dborderowner.ErrInvalid
	}
	client := &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &CNPGQualificationCollector{origin: origin, client: client, timeout: cfg.Timeout, verifier: verifier,
		signingKey: bytes.Clone(cfg.SigningKey), credentials: cfg.Credentials, readAudit: cfg.ReadAudit}, nil
}

const (
	CNPGKindQualificationStatePath   = "/internal/cnpg/qualification-capture/v1"
	CNPGKindQualificationVerifierURI = "spiffe://iori-kind.local/database-workload/verifier"
)

// Capture implements CaptureCNPGQualificationDryRun. It makes one bounded
// native dry-run POST using the independently derived draft and signs only an
// authenticated and unambiguous response/audit pair for the current order.
func (c *CNPGQualificationCollector) Capture(ctx context.Context, request CNPGQualificationRequest, raw []byte) (SignedCNPGQualificationCapture, error) {
	if len(raw) == 0 || len(raw) > maxReviewSize {
		return SignedCNPGQualificationCapture{}, dborderowner.ErrInvalid
	}
	return c.capture(ctx, request, raw)
}

// CaptureInstalled reconstructs the exact draft from the independently
// confirmed order and checks all digests before sending the dry-run.
func (c *CNPGQualificationCollector) CaptureInstalled(ctx context.Context, request CNPGQualificationRequest) (SignedCNPGQualificationCapture, error) {
	return c.capture(ctx, request, nil)
}

func (c *CNPGQualificationCollector) capture(ctx context.Context, request CNPGQualificationRequest, raw []byte) (SignedCNPGQualificationCapture, error) {
	var empty SignedCNPGQualificationCapture
	uri := request.RequestURI()
	if c == nil || c.client == nil || uri == "" || request.Actor != c.verifier.actor {
		return empty, dborderowner.ErrInvalid
	}
	draft, err := c.verifier.renderer.Draft(request.Order)
	if err != nil {
		return empty, err
	}
	index := slices.Index(cnpgRegistryOrder[:], request.Operation)
	if index < 0 || request.Target != draft.Objects[index].Target {
		return empty, dborderowner.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	draft, state, err := c.verifier.currentDraft(ctx, draft)
	if err != nil {
		return empty, err
	}
	object := draft.Objects[index]
	if raw != nil && !bytes.Equal(raw, object.Object) || request != c.verifier.dryRunRequest(draft, state, index, request.Nonce) {
		return empty, dborderowner.ErrDenied
	}
	token, err := c.credentials(ctx, state.Namespace, c.verifier.actor)
	if err != nil || ctx.Err() != nil || len(token) > maxCNPGWriterBearerBytes || !cnpgWriterBearer.MatchString(token) {
		return empty, dborderowner.ErrUnavailable
	}
	startedAt := time.Now().UTC()
	auditID, response, err := postCNPGDryRun(ctx, c.client, c.origin, uri, object.Object, token, http.StatusCreated)
	finishedAt := time.Now().UTC()
	if err != nil || ctx.Err() != nil || auditID == request.Nonce {
		return empty, dborderowner.ErrUnavailable
	}
	batch, err := c.readAudit(ctx, CNPGQualificationAuditQuery{Target: request.Target, RequestURI: uri, AuditID: auditID,
		StartedAt: startedAt, FinishedAt: finishedAt})
	if err != nil || ctx.Err() != nil || batch.Namespace != state.Namespace || len(batch.Events) != 1 || len(batch.Events[0]) > maxReviewSize {
		return empty, dborderowner.ErrUnavailable
	}
	capture := CNPGQualificationCapture{Request: request, StartedAt: startedAt, FinishedAt: finishedAt, Status: http.StatusCreated,
		AuditID: auditID, Audit: bytes.Clone(batch.Events[0]), Response: response}
	if !validCNPGQualificationCapture(object, request, capture, time.Now().UTC()) {
		return empty, dborderowner.ErrDenied
	}
	current, err := c.verifier.currentState(ctx, draft)
	if err != nil {
		return empty, err
	}
	if current != state {
		return empty, dborderowner.ErrDenied
	}
	message, err := CNPGQualificationCaptureMessage(capture)
	if err != nil || ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	return SignedCNPGQualificationCapture{Capture: capture, Signature: ed25519.Sign(c.signingKey, message)}, nil
}

func postCNPGDryRun(ctx context.Context, client *http.Client, origin, uri string, body []byte, token string,
	wantStatus int,
) (string, json.RawMessage, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+uri, bytes.NewReader(body))
	if err != nil || request.URL.RequestURI() != uri {
		return "", nil, dborderowner.ErrInvalid
	}
	request.GetBody = nil
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Cache-Control", "no-store")
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := client.Do(request)
	if err != nil {
		return "", nil, dborderowner.ErrUnavailable
	}
	defer response.Body.Close()
	media, params, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	charset, hasCharset := params["charset"]
	auditIDs := response.Header.Values("Audit-ID")
	if response.StatusCode != wantStatus || err != nil || media != "application/json" ||
		len(response.Header.Values("Content-Type")) != 1 || (hasCharset && !strings.EqualFold(charset, "utf-8")) ||
		len(response.Header.Values("Content-Encoding")) != 0 || response.ContentLength > maxReviewSize ||
		len(auditIDs) != 1 || !jwsv1.ValidJTI(auditIDs[0]) {
		return "", nil, dborderowner.ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxReviewSize+1))
	if err != nil || len(raw) > maxReviewSize || len(response.Trailer.Values("Audit-ID")) != 0 || ctx.Err() != nil {
		return "", nil, dborderowner.ErrUnavailable
	}
	return auditIDs[0], raw, nil
}

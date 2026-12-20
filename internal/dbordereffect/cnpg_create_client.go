// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

const (
	maxCNPGWriterBearerBytes    = 16 << 10
	cnpgUnsentRetirementTimeout = 5 * time.Second
)

// ErrUnconfirmedCNPGCreate means a reserved attempt has an unresolved native
// outcome or retirement. Resolve the attempt from independent evidence.
var ErrUnconfirmedCNPGCreate = fmt.Errorf("%w: CNPG CREATE response unconfirmed", dborderowner.ErrUnavailable)

var cnpgWriterBearer = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+=*$`)

// CNPGCreateCredential supplies a dedicated Kubernetes writer credential for
// the exact enrolled namespace lifetime and writer identity. Server-only
// admission also requires the current Pod-bound token with its Kubernetes JTI.
type CNPGCreateCredential func(context.Context, NamespaceTarget, WriterIdentity) (string, error)

// ConfirmCNPGAdmissionGuard confirms current fail-closed CREATE coverage for
// the installed writer and namespace. The returned deadline is the latest time
// covered by the installation's active enrollment. A webhook listener alone
// does not establish API-server invocation or identify the active policy.
type ConfirmCNPGAdmissionGuard func(context.Context, NamespaceTarget, WriterIdentity) (time.Time, error)

// ReserveCNPGCreate authorizes one native send only on a new WAL-confirmed
// reservation for the exact intent and writer-attempt ID. The owner denies
// retries of a pending or retired reservation.
type ReserveCNPGCreate func(context.Context, dborderowner.EffectIntent, string) error

// RetireCNPGCreate permanently closes the exact unspent attempt in the
// reservation journal. A nil result confirms the retirement through WAL.
type RetireCNPGCreate func(context.Context, dborderowner.EffectIntent, string) error

// CNPGCreateClientConfig belongs to the external database owner. The installed
// writer's RBAC only allows creation of the supported CNPG resources in the
// enrolled namespace. VerifyNamespace must read the live active namespace UID.
// ResolvePlan must use the trusted frozen plan independently of the input body.
// Install the fail-closed validating webhook before using the client.
type CNPGCreateClientConfig struct {
	Origin           string
	CAFile           string
	RootCAs          *x509.CertPool // Installed roots read from CAFile when it is a Kubernetes projection.
	ServerSPKISHA256 [sha256.Size]byte
	Timeout          time.Duration
	Namespace        NamespaceTarget
	Writer           WriterIdentity
	Credentials      CNPGCreateCredential
	VerifyNamespace  VerifyNamespace
	ConfirmGuard     ConfirmCNPGAdmissionGuard
	ResolvePlan      ResolveCreatePlan
	Reserve          ReserveCNPGCreate
	Retire           RetireCNPGCreate
	dispatches       *cnpgCreateDispatches
}

type CNPGCreateClient struct {
	cfg    CNPGCreateClientConfig
	origin url.URL
	client *http.Client
}

func NewCNPGCreateClient(cfg CNPGCreateClientConfig) (*CNPGCreateClient, error) {
	origin, err := ioriclient.NormalizeOrigin(cfg.Origin)
	if err != nil || origin != cfg.Origin || cfg.CAFile == "" || cfg.ServerSPKISHA256 == ([sha256.Size]byte{}) ||
		cfg.Timeout <= 0 || cfg.Timeout > 30*time.Second ||
		!observedNamespaceValid(cfg.Namespace) || !principal.MatchString(cfg.Writer.Username) || !jwsv1.ValidJTI(cfg.Writer.UID) ||
		cfg.Credentials == nil || cfg.VerifyNamespace == nil || cfg.ConfirmGuard == nil || cfg.ResolvePlan == nil ||
		cfg.Reserve == nil || cfg.Retire == nil {
		return nil, dborderowner.ErrInvalid
	}
	endpoint, err := url.Parse(origin)
	if err != nil {
		return nil, dborderowner.ErrInvalid
	}
	transport, err := NewCNPGKubernetesTransport(cfg.CAFile, cfg.RootCAs, cfg.ServerSPKISHA256)
	if err != nil {
		return nil, dborderowner.ErrInvalid
	}
	client := &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &CNPGCreateClient{cfg: cfg, origin: *endpoint, client: client}, nil
}

// NewCNPGKubernetesTransport verifies the Kubernetes serving key after normal
// TLS verification. Supply installed roots when the CA came from a trusted
// Kubernetes projection reader, or let the transport open a regular CA file.
func NewCNPGKubernetesTransport(caFile string, roots *x509.CertPool, serverPin [sha256.Size]byte) (*http.Transport, error) {
	if caFile == "" || serverPin == ([sha256.Size]byte{}) || roots != nil && roots.Equal(x509.NewCertPool()) {
		return nil, dborderowner.ErrInvalid
	}
	if roots != nil {
		caFile = ""
	}
	transport, err := ioriclient.NewSingleExchangeTransport(caFile)
	if err != nil {
		return nil, err
	}
	if roots != nil {
		transport.TLSClientConfig.RootCAs = roots.Clone()
	}
	transport.TLSClientConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
			sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != serverPin {
			return dborderowner.ErrDenied
		}
		return nil
	}
	return transport, nil
}

// Create makes one live native POST of an exact frozen plan object. Render the
// object with the Kubernetes defaults required by the approved admission body.
// Admission spends the permit. The client reserves the writer-attempt ID in
// the owner journal before sending it in CreateOptions. Both a valid HTTP
// response and an unconfirmed attempt require an independent native observer
// before advancing the order. A reservation blocks another send even when
// admission has no dispatch to observe yet.
func (c *CNPGCreateClient) Create(ctx context.Context, order dborderowner.EffectOrder, target CreateTarget,
	operation dborderowner.EffectOperation, object []byte,
) error {
	if c == nil || c.client == nil || target.NamespaceTarget != c.cfg.Namespace || order.Key.Scope != target.Scope ||
		!objectName(target.Name) || target.Resource == "" || cnpgResource(target.Kind) != target.Resource ||
		!allowsOperation(target.Kind, operation) || len(object) > maxReviewSize ||
		!dnsLabel.MatchString(order.Key.RequestID) || !jwsv1.ValidJTI(order.AttemptID) || !jwsv1.ValidJTI(order.DecisionID) {
		return dborderowner.ErrInvalid
	}
	body := bytes.Clone(object)
	digest, ok := cnpgCreateSubmissionDigest(target, body)
	if !ok {
		return dborderowner.ErrInvalid
	}
	exchangeUntil := time.Now().Add(c.cfg.Timeout)
	ctx, cancel := context.WithDeadline(ctx, exchangeUntil)
	defer cancel()
	deadline, _ := ctx.Deadline()
	// The server-only writer cannot recover a sent CREATE from missing audit
	// evidence. Let a later reconcile start a full exchange if this pass or
	// the current assignment session is already close to its deadline.
	if ctx.Err() != nil || (c.cfg.dispatches != nil && deadline.Before(exchangeUntil)) {
		return dborderowner.ErrUnavailable
	}
	plan, err := c.cfg.ResolvePlan(ctx, target, c.cfg.Writer)
	if err != nil || ctx.Err() != nil {
		return dborderowner.ErrUnavailable
	}
	if plan.Order != order || plan.Operation != operation || !matchesPlan(target, c.cfg.Writer, digest, plan) {
		return dborderowner.ErrDenied
	}
	guardUntil, err := c.cfg.ConfirmGuard(ctx, target.NamespaceTarget, c.cfg.Writer)
	if err != nil || ctx.Err() != nil || !time.Now().Before(guardUntil) {
		return dborderowner.ErrUnavailable
	}
	ctx, cancelGuard := context.WithDeadline(ctx, guardUntil)
	defer cancelGuard()
	token, err := c.cfg.Credentials(ctx, target.NamespaceTarget, c.cfg.Writer)
	if err != nil || ctx.Err() != nil || len(token) > maxCNPGWriterBearerBytes || !cnpgWriterBearer.MatchString(token) {
		return dborderowner.ErrUnavailable
	}
	var actor kubeobserve.PreparedWorkloadCreateActor
	if c.cfg.dispatches != nil {
		var expires time.Time
		actor, expires, err = cnpgDispatchCredential(token, c.cfg.Writer)
		if err != nil {
			return err
		}
		var cancelCredential context.CancelFunc
		ctx, cancelCredential = context.WithDeadline(ctx, expires)
		defer cancelCredential()
	}
	if err := c.cfg.VerifyNamespace(ctx, target.NamespaceTarget); err != nil || ctx.Err() != nil {
		return dborderowner.ErrUnavailable
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return dborderowner.ErrUnavailable
	}
	attemptID := id.String()

	endpoint := c.origin
	endpoint.Path = "/apis/" + cnpgGroup + "/" + cnpgVersion + "/namespaces/" + target.Namespace + "/" + target.Resource
	endpoint.RawQuery = cnpgCreateQuery(attemptID)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return dborderowner.ErrInvalid
	}
	// POST on a fresh connection, with no automatic replay or redirect.
	request.GetBody = nil
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Cache-Control", "no-store")
	request.Header.Set("Authorization", "Bearer "+token)
	intent := plan.intent()
	if err := c.cfg.Reserve(ctx, intent, attemptID); err != nil {
		if c.cfg.dispatches != nil && errors.Is(err, dborderowner.ErrUnavailable) {
			// The reservation can commit before its WAL confirmation fails.
			// This caller still knows it has not armed or sent this attempt.
			return c.retireUnsent(ctx, intent, attemptID)
		}
		return bindingPortError(err)
	}
	if ctx.Err() != nil {
		return c.retireUnsent(ctx, intent, attemptID)
	}
	freshGuardUntil, err := c.cfg.ConfirmGuard(ctx, target.NamespaceTarget, c.cfg.Writer)
	if err != nil {
		return c.retireUnsent(ctx, intent, attemptID)
	}
	send, cancelSend := context.WithDeadline(ctx, freshGuardUntil)
	defer cancelSend()
	if send.Err() != nil {
		return c.retireUnsent(ctx, intent, attemptID)
	}
	if c.cfg.dispatches != nil {
		closeDispatch, err := c.cfg.dispatches.arm(send, target, intent, attemptID, actor)
		if err != nil {
			return c.retireUnsent(ctx, intent, attemptID)
		}
		defer closeDispatch()
	}
	return c.postCreate(request.WithContext(send), target, digest)
}

func (c *CNPGCreateClient) retireUnsent(ctx context.Context, intent dborderowner.EffectIntent, attemptID string) error {
	// The reservation is confirmed and the HTTP client has yet to run. Close
	// the attempt even when the original request or guard deadline expired.
	retire, cancel := context.WithTimeout(context.WithoutCancel(ctx), cnpgUnsentRetirementTimeout)
	defer cancel()
	if err := c.cfg.Retire(retire, intent, attemptID); err != nil || retire.Err() != nil {
		return ErrUnconfirmedCNPGCreate
	}
	return dborderowner.ErrUnavailable
}

func cnpgCreateSubmissionDigest(target CreateTarget, raw []byte) (string, bool) {
	object := jsonObject(raw)
	metadata, _ := object["metadata"].(map[string]any)
	if _, exists := object["status"]; exists {
		return "", false
	}
	// The shared admission fingerprint ignores server-generated metadata. The
	// client requires those fields to be absent on the outgoing object.
	for _, field := range []string{"uid", "resourceVersion", "managedFields", "creationTimestamp", "generation"} {
		if _, exists := metadata[field]; exists {
			return "", false
		}
	}
	return bodyDigest(target, object)
}

func (c *CNPGCreateClient) postCreate(request *http.Request, target CreateTarget, digest string) error {
	response, err := c.client.Do(request)
	if err != nil {
		return ErrUnconfirmedCNPGCreate
	}
	defer response.Body.Close()
	mediaType, parameters, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	charset, hasCharset := parameters["charset"]
	if response.StatusCode != http.StatusCreated || err != nil || mediaType != "application/json" ||
		(hasCharset && !strings.EqualFold(charset, "utf-8")) || len(response.Header.Values("Content-Type")) != 1 ||
		len(response.Header.Values("Content-Encoding")) != 0 || response.ContentLength > maxReviewSize {
		return ErrUnconfirmedCNPGCreate
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxReviewSize+1))
	defer clear(raw)
	if err != nil || request.Context().Err() != nil {
		return ErrUnconfirmedCNPGCreate
	}
	object := jsonObject(raw)
	if _, _, ok := nativeCNPGObject(object, target); !ok {
		return ErrUnconfirmedCNPGCreate
	}
	if actual, ok := bodyDigest(target, object); !ok || actual != digest {
		return ErrUnconfirmedCNPGCreate
	}
	return nil
}

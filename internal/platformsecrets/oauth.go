// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformsecrets

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"os"
	"regexp"
	"syscall"
	"time"

	"github.com/PRO-Robotech/iori/internal/kanameauthority"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

const OAuthEnrollmentAgentSocket = "/run/iori/bao-agent/oauth-enrollment.sock"

// OAuthEnrollmentPurpose selects one fixed credential pair on the installation's mount.
type OAuthEnrollmentPurpose string

const (
	OAuthPrimary      OAuthEnrollmentPurpose = "primary"
	OAuthRegistration OAuthEnrollmentPurpose = "registration"
	OAuthVault        OAuthEnrollmentPurpose = "vault"
	OAuthBrowser      OAuthEnrollmentPurpose = kanameauthority.BrowserEnrollmentPurpose
)

func (p OAuthEnrollmentPurpose) Valid() bool {
	return p == OAuthPrimary || p == OAuthRegistration || p == OAuthVault || p == OAuthBrowser
}

var (
	oauthAttempt          = regexp.MustCompile(`^[0-9a-f]{32}$`)
	oauthBinding          = regexp.MustCompile(`^[0-9a-f]{64}$`)
	errOAuthAgentNotReady = errors.New("OAuth enrollment Agent is not ready")
)

// OAuthAgentReadinessReason contains only fixed diagnostic codes for the Agent probe.
type OAuthAgentReadinessReason uint8

const (
	OAuthAgentReadinessUnknown OAuthAgentReadinessReason = iota
	OAuthAgentSocketUnavailable
	OAuthAgentTransportTimeout
	OAuthAgentUnauthorized
	OAuthAgentForbidden
	OAuthAgentRateLimited
	OAuthAgentServerError
)

func (reason OAuthAgentReadinessReason) Code() string {
	switch reason {
	case OAuthAgentSocketUnavailable:
		return "unix-socket-unavailable"
	case OAuthAgentTransportTimeout:
		return "transport-timeout"
	case OAuthAgentUnauthorized:
		return "http-401"
	case OAuthAgentForbidden:
		return "http-403"
	case OAuthAgentRateLimited:
		return "http-429"
	case OAuthAgentServerError:
		return "http-5xx"
	default:
		return ""
	}
}

type oauthAgentRetryError OAuthAgentReadinessReason

func (oauthAgentRetryError) Error() string { return errOAuthAgentNotReady.Error() }
func (oauthAgentRetryError) Unwrap() error { return errOAuthAgentNotReady }

func OAuthAgentReadinessReasonOf(err error) OAuthAgentReadinessReason {
	var retry oauthAgentRetryError
	if errors.As(err, &retry) {
		return OAuthAgentReadinessReason(retry)
	}
	return OAuthAgentReadinessUnknown
}

// OAuthEnrollmentClaim binds a single attempt to its public installation receipt.
type OAuthEnrollmentClaim struct {
	Attempt string
	Binding string
}

func (c OAuthEnrollmentClaim) Valid() bool {
	return oauthAttempt.MatchString(c.Attempt) && oauthBinding.MatchString(c.Binding)
}

// OAuthEnrollmentBinding ties the public receipt to its installation, object
// UID, issuer and exact OAuth callback. Neither side needs to export a secret.
func OAuthEnrollmentBinding(installation, namespace, release, name, uid string, purpose OAuthEnrollmentPurpose, client, issuer, audience, callback string) string {
	scope, _ := json.Marshal([]string{
		"iori.portal-oauth.v2", installation, namespace, release, name, uid,
		string(purpose), client, issuer, audience, callback,
	})
	digest := sha256.Sum256(scope)
	return hex.EncodeToString(digest[:])
}

// OAuthEnrollmentCredentials is the private version-one receipt. The caller
// owns Client.ClientSecret and clears it after verifying or persisting it.
type OAuthEnrollmentCredentials struct {
	Claim  OAuthEnrollmentClaim
	Client kanameauthority.InteractiveClientCredentials
}

func (r OAuthEnrollmentCredentials) Valid() bool {
	return r.Claim.Valid() && kanameauthority.ValidInteractiveClientID(r.Client.ID) &&
		kanameauthority.ValidInteractiveOAuthClientID(r.Client.ClientID) &&
		kanameauthority.ValidInteractiveClientSecret(string(r.Client.ClientSecret))
}

// OAuthEnrollmentStore uses the dedicated auto-auth Agent for standalone
// portal enrollment. The platform controller uses the write-only publisher.
type OAuthEnrollmentStore struct {
	agent   agentStore
	prefix  string
	publish func(context.Context, string, string, []byte) (map[string]any, error)
}

// OAuthEnrollmentWriter can reserve a claim, persist the one-time credential
// and check its live metadata. It cannot read a stored client secret.
type OAuthEnrollmentWriter struct {
	store OAuthEnrollmentStore
}

func OpenOAuthEnrollmentWriter(purpose OAuthEnrollmentPurpose,
	request func(context.Context, string, string, []byte) (map[string]any, error),
) (*OAuthEnrollmentWriter, error) {
	if !purpose.Valid() || request == nil {
		return nil, errors.New("invalid OAuth enrollment publisher")
	}
	return &OAuthEnrollmentWriter{store: OAuthEnrollmentStore{
		prefix: "prt-iori/cli-oauth/" + string(purpose) + "/v1/", publish: request,
	}}, nil
}

func (w *OAuthEnrollmentWriter) ReadClaim(ctx context.Context) (OAuthEnrollmentClaim, error) {
	return w.store.ReadClaim(ctx)
}

func (w *OAuthEnrollmentWriter) CreateClaim(ctx context.Context, claim OAuthEnrollmentClaim) error {
	return w.store.CreateClaim(ctx, claim)
}

func (w *OAuthEnrollmentWriter) CreateCredentials(ctx context.Context, credentials OAuthEnrollmentCredentials) error {
	return w.store.CreateCredentials(ctx, credentials)
}

func (w *OAuthEnrollmentWriter) ConfirmCredentials(ctx context.Context) error {
	absent, err := w.store.metadataAbsent(ctx, "credentials")
	if err != nil {
		return err
	}
	if absent {
		return ErrNotFound
	}
	return nil
}

func OpenOAuthEnrollmentStore(purpose OAuthEnrollmentPurpose, socket string) (*OAuthEnrollmentStore, error) {
	if !purpose.Valid() || purpose == OAuthBrowser || socket != OAuthEnrollmentAgentSocket {
		return nil, errors.New("invalid OAuth enrollment Agent configuration")
	}
	return &OAuthEnrollmentStore{agent: newAgentStore(socket), prefix: "prt-iori/cli-oauth/" + string(purpose) + "/v1/"}, nil
}

func (s *OAuthEnrollmentStore) Close() { s.agent.client.CloseIdleConnections() }

// AwaitReady lets the native Agent finish auto-auth before the Job makes any
// changes. The probe does not supply bootstrap authorization.
func (s *OAuthEnrollmentStore) AwaitReady(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var reason OAuthAgentReadinessReason
	for {
		_, err := s.ReadClaim(ctx)
		if err == nil || errors.Is(err, ErrNotFound) {
			return nil
		}
		if !errors.Is(err, errOAuthAgentNotReady) {
			return err
		}
		// A request interrupted by the readiness deadline supplies no new
		// transport observation. Keep the preceding completed probe's cause.
		if latest := OAuthAgentReadinessReasonOf(err); latest != OAuthAgentReadinessUnknown || ctx.Err() == nil {
			reason = latest
		}
		select {
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) && reason != OAuthAgentReadinessUnknown {
				return oauthAgentRetryError(reason)
			}
			return errOAuthAgentNotReady
		case <-ticker.C:
		}
	}
}

func (s *OAuthEnrollmentStore) ReadClaim(ctx context.Context) (OAuthEnrollmentClaim, error) {
	data, err := s.read(ctx, "claim")
	if err != nil {
		return OAuthEnrollmentClaim{}, err
	}
	claim := parseOAuthClaim(data)
	if len(data) != 2 || !claim.Valid() {
		return OAuthEnrollmentClaim{}, errors.New("invalid OAuth enrollment KV claim")
	}
	return claim, nil
}

func (s *OAuthEnrollmentStore) ReadCredentials(ctx context.Context) (OAuthEnrollmentCredentials, error) {
	data, err := s.read(ctx, "credentials")
	if err != nil {
		return OAuthEnrollmentCredentials{}, err
	}
	resourceID, _ := data["resource_id"].(string)
	clientID, _ := data["client_id"].(string)
	secret, _ := data["client_secret"].(string)
	delete(data, "client_secret")
	receipt := OAuthEnrollmentCredentials{
		Claim: parseOAuthClaim(data),
		Client: kanameauthority.InteractiveClientCredentials{
			ID: resourceID, ClientID: clientID, ClientSecret: []byte(secret),
		},
	}
	if len(data) != 4 || !receipt.Valid() {
		clear(receipt.Client.ClientSecret)
		return OAuthEnrollmentCredentials{}, errors.New("invalid OAuth enrollment KV credentials")
	}
	return receipt, nil
}

func parseOAuthClaim(data map[string]any) OAuthEnrollmentClaim {
	attempt, _ := data["attempt"].(string)
	binding, _ := data["binding"].(string)
	return OAuthEnrollmentClaim{Attempt: attempt, Binding: binding}
}

func (s *OAuthEnrollmentStore) CreateClaim(ctx context.Context, claim OAuthEnrollmentClaim) error {
	if !claim.Valid() {
		return errors.New("invalid OAuth enrollment claim")
	}
	return s.create(ctx, "claim", claim, nil)
}

func (s *OAuthEnrollmentStore) CreateCredentials(ctx context.Context, receipt OAuthEnrollmentCredentials) error {
	if !receipt.Valid() {
		return errors.New("invalid OAuth enrollment credentials")
	}
	return s.create(ctx, "credentials", receipt.Claim, &receipt.Client)
}

func (s *OAuthEnrollmentStore) create(ctx context.Context, leaf string, claim OAuthEnrollmentClaim, client *kanameauthority.InteractiveClientCredentials) error {
	// Every field has already passed its ASCII-only validator. Keep the only
	// serialized copy of the request in a buffer owned by this invocation.
	body := make([]byte, 0, 320)
	body = append(body, `{"options":{"cas":0},"data":{"attempt":"`...)
	body = append(body, claim.Attempt...)
	body = append(body, `","binding":"`...)
	body = append(body, claim.Binding...)
	if client != nil {
		body = append(body, `","resource_id":"`...)
		body = append(body, client.ID...)
		body = append(body, `","client_id":"`...)
		body = append(body, client.ClientID...)
		body = append(body, `","client_secret":"`...)
		body = append(body, client.ClientSecret...)
	}
	body = append(body, `"}}`...)
	defer clear(body)
	data, err := s.call(ctx, "data", leaf, body)
	if err != nil || data["version"] != json.Number("1") {
		return errors.New("unconfirmed OAuth enrollment KV create")
	}
	return nil
}

func (s *OAuthEnrollmentStore) read(ctx context.Context, leaf string) (map[string]any, error) {
	absent, err := s.metadataAbsent(ctx, leaf)
	if err != nil {
		return nil, err
	}
	reply, err := s.call(ctx, "data", leaf, nil)
	if errors.Is(err, ErrNotFound) && absent {
		return nil, ErrNotFound
	}
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, errors.New("OAuth enrollment KV data missing for existing metadata")
		}
		return nil, err
	}
	metadata, _ := reply["metadata"].(map[string]any)
	data, ok := reply["data"].(map[string]any)
	if !ok || metadata["version"] != json.Number("1") || !liveOAuthKVVersion(metadata) {
		return nil, errors.New("invalid OAuth enrollment KV data")
	}
	if absent {
		// A writer may have committed between the metadata and data reads.
		// Accept that record only after verifying its current metadata too.
		absent, err = s.metadataAbsent(ctx, leaf)
		if err != nil || absent {
			return nil, errors.New("unconfirmed OAuth enrollment KV metadata")
		}
	}
	return data, nil
}

func (s *OAuthEnrollmentStore) metadataAbsent(ctx context.Context, leaf string) (bool, error) {
	data, err := s.call(ctx, "metadata", leaf, nil)
	if errors.Is(err, ErrNotFound) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	versions, _ := data["versions"].(map[string]any)
	current, _ := versions["1"].(map[string]any)
	if data["current_version"] != json.Number("1") || len(versions) != 1 || !liveOAuthKVVersion(current) {
		return false, errors.New("invalid OAuth enrollment KV version metadata")
	}
	return false, nil
}

func liveOAuthKVVersion(version map[string]any) bool {
	return version["deletion_time"] == "" && version["destroyed"] == false
}

func (s *OAuthEnrollmentStore) call(ctx context.Context, section, leaf string, body []byte) (map[string]any, error) {
	method := http.MethodGet
	if body != nil {
		method = http.MethodPost
	}
	path := Mount + "/" + section + "/" + s.prefix + leaf
	if s.publish != nil {
		return s.publish(ctx, method, path, body)
	}
	request, err := http.NewRequestWithContext(ctx, method, "http://localhost/v1/"+path, bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("invalid OAuth enrollment Agent request")
	}
	request.GetBody = nil
	request.Header.Set("X-Vault-Request", "true")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Cache-Control", "no-store")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := s.agent.client.Do(request)
	if err != nil {
		return nil, oauthAgentTransportError(ctx, err)
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusUnauthorized:
		return nil, oauthAgentRetryError(OAuthAgentUnauthorized)
	case http.StatusForbidden:
		return nil, oauthAgentRetryError(OAuthAgentForbidden)
	case http.StatusTooManyRequests:
		return nil, oauthAgentRetryError(OAuthAgentRateLimited)
	default:
		if response.StatusCode >= http.StatusInternalServerError && response.StatusCode < 600 {
			return nil, oauthAgentRetryError(OAuthAgentServerError)
		}
		if response.StatusCode >= http.StatusInternalServerError {
			return nil, errOAuthAgentNotReady
		}
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || len(response.Header.Values("Content-Type")) != 1 ||
		len(response.Header.Values("Content-Encoding")) != 0 ||
		(response.StatusCode != http.StatusOK && response.StatusCode != http.StatusNotFound) {
		return nil, errors.New("OAuth enrollment KV request rejected")
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxKVReply+1))
	defer clear(raw)
	if err != nil || len(raw) > maxKVReply {
		return nil, errors.New("invalid OAuth enrollment KV reply")
	}
	reply, err := nativecreate.DecodeObject(raw)
	if err != nil {
		return nil, errors.New("malformed OAuth enrollment KV reply")
	}
	if response.StatusCode == http.StatusNotFound {
		messages, ok := reply["errors"].([]any)
		if method == http.MethodGet && len(reply) == 1 && ok && len(messages) == 0 {
			return nil, ErrNotFound
		}
		return nil, errors.New("unconfirmed OAuth enrollment KV absence")
	}
	data, ok := reply["data"].(map[string]any)
	if !ok || reply["errors"] != nil || reply["auth"] != nil || reply["wrap_info"] != nil {
		return nil, errors.New("invalid OAuth enrollment KV envelope")
	}
	return data, nil
}

func oauthAgentTransportError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return errOAuthAgentNotReady
	}
	var networkError net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) ||
		(errors.As(err, &networkError) && networkError.Timeout()) {
		return oauthAgentRetryError(OAuthAgentTransportTimeout)
	}
	var dial *net.OpError
	if errors.As(err, &dial) && dial.Op == "dial" && dial.Net == "unix" &&
		(errors.Is(dial.Err, syscall.ENOENT) || errors.Is(dial.Err, syscall.ECONNREFUSED) ||
			errors.Is(dial.Err, syscall.ENOTSOCK) || errors.Is(dial.Err, syscall.EACCES) || errors.Is(dial.Err, syscall.EPERM)) {
		return oauthAgentRetryError(OAuthAgentSocketUnavailable)
	}
	return errOAuthAgentNotReady
}

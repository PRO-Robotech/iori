// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/PRO-Robotech/corelib/acrlevel"
	"google.golang.org/grpc/codes"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

const (
	portalSessions       = "/cli/v1/sessions"
	maxPortalJSON        = 24 << 10
	maxSessionDuration   = 5 * time.Minute
	portalSessionSkew    = 30 * time.Second
	portalRequestTimeout = 15 * time.Second
)

var (
	sessionUserCode   = regexp.MustCompile(`^[A-Z0-9]+(-[A-Z0-9]+)?$`)
	errPortalResponse = errors.New("invalid Iori portal response")
	errPortalRedeem   = errors.New("Iori sign-in exchange failed, repeat the login command to start a new session")
	errPortalIdentity = errors.New("Iori portal returned a Kaname credential that did not verify for this login")
	errSessionExpired = errors.New("Iori sign-in session expired, repeat the login command")
)

type loginStart struct {
	APIOrigin     string `json:"apiOrigin"`
	Callback      string `json:"callback"`
	State         string `json:"state"`
	CodeChallenge string `json:"codeChallenge"`
	ACR           string `json:"acr,omitempty"`
}

type loginSession struct {
	SessionID       string `json:"sessionId"`
	VerificationURL string `json:"verificationUrl"`
	UserCode        string `json:"userCode"`
	ExpiresAt       string `json:"expiresAt"`
}

type loginRedeem struct {
	Code         string `json:"code"`
	CodeVerifier string `json:"codeVerifier"`
}

type loginReceipt struct {
	AccessToken string `json:"accessToken"`
	ExpiresAt   string `json:"expiresAt"`
}

type portalStatusError int

func (e portalStatusError) Error() string {
	return fmt.Sprintf("Iori portal rejected the request (HTTP %d)", int(e))
}

func (e portalStatusError) Unwrap() error {
	switch e {
	case http.StatusTooManyRequests:
		return &ioriclient.APIError{HTTPStatus: int(e), Code: codes.ResourceExhausted, Reason: "RATE_LIMITED"}
	case http.StatusServiceUnavailable:
		return &ioriclient.APIError{HTTPStatus: int(e), Code: codes.Unavailable}
	default:
		return nil
	}
}

func browserLogin(ctx context.Context, configured profile, options loginOptions, diagnostics io.Writer) (storedCredential, error) {
	apiOrigin, portalOrigin, err := profileOrigins(configured.APIURL, configured.PortalURL)
	if err != nil {
		return storedCredential{}, err
	}
	if configured.PortalClientID == "" {
		return storedCredential{}, errors.New("Iori login requires a trusted Kaname portal client ID")
	}
	verification, err := configured.verifier()
	if err != nil {
		return storedCredential{}, err
	}
	transport, err := ioriclient.NewSingleExchangeTransport(configured.CAFile)
	if err != nil {
		return storedCredential{}, err
	}
	defer transport.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, maxSessionDuration)
	defer cancel()
	callbackAddress := net.JoinHostPort("127.0.0.1", strconv.FormatUint(uint64(options.callbackPort), 10))
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", callbackAddress)
	if err != nil {
		if ctx.Err() != nil {
			return storedCredential{}, ctx.Err()
		}
		return storedCredential{}, errors.New("cannot open the Iori login loopback listener")
	}
	defer listener.Close()
	callback := url.URL{Scheme: "http", Host: listener.Addr().String(), Path: "/iori-cli/" + randomLoginToken()}
	state, verifier := randomLoginToken(), randomLoginToken()
	digest := sha256.Sum256([]byte(verifier))
	start := loginStart{APIOrigin: apiOrigin, Callback: callback.String(), State: state,
		CodeChallenge: base64.RawURLEncoding.EncodeToString(digest[:]), ACR: options.acr}
	raw, err := portalPost(ctx, transport, portalOrigin+portalSessions, start, http.StatusCreated)
	if err != nil {
		return storedCredential{}, err
	}
	var session loginSession
	if !decodePortalJSON(raw, &session, "sessionId", "verificationUrl", "userCode", "expiresAt") ||
		!validLoginToken(session.SessionID) || len(session.UserCode) < 6 || len(session.UserCode) > 24 ||
		!sessionUserCode.MatchString(session.UserCode) {
		return storedCredential{}, errPortalResponse
	}
	endpoint := portalOrigin + portalSessions + "/" + session.SessionID
	expires, valid := utcExpiry(session.ExpiresAt)
	now := time.Now()
	if !valid || !expires.After(now) || expires.After(now.Add(maxSessionDuration+portalSessionSkew)) || session.VerificationURL != endpoint {
		return storedCredential{}, errPortalResponse
	}
	ctx, stop := context.WithDeadline(ctx, expires)
	defer stop()
	code, err := awaitLoginCallback(ctx, listener, callback, state, session, options.noBrowser, diagnostics)
	if err != nil {
		return storedCredential{}, err
	}
	raw, err = portalPost(ctx, transport, endpoint+":redeem", loginRedeem{Code: code, CodeVerifier: verifier}, http.StatusOK)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return storedCredential{}, err
		}
		if ioriclient.ExitCode(err) == 10 {
			return storedCredential{}, fmt.Errorf("%w (%w)", errPortalRedeem, err)
		}
		return storedCredential{}, errPortalRedeem
	}
	defer clear(raw)
	var receipt loginReceipt
	if !decodePortalJSON(raw, &receipt, "accessToken", "expiresAt") {
		return storedCredential{}, errPortalRedeem
	}
	verified, err := verification.Verify(receipt.AccessToken)
	credentialExpiry, valid := utcExpiry(receipt.ExpiresAt)
	if err != nil || !valid || !verified.ExpiresAt.Equal(credentialExpiry) ||
		!strings.HasPrefix(verified.Credential.SubjectID, "user:") || verified.Credential.ClientID != configured.PortalClientID ||
		!acrlevel.Satisfies(verified.ACR, options.acr) ||
		(options.vault && (len(receipt.AccessToken) > ioriclient.MaxOriginalBearerBytes ||
			!directKanameAudience(receipt.AccessToken, configured.Audience))) ||
		(options.registration && !directKanameAudience(receipt.AccessToken, configured.Audience)) {
		return storedCredential{}, errPortalIdentity
	}
	return storedCredential{APIOrigin: apiOrigin, PortalOrigin: portalOrigin, AccessToken: receipt.AccessToken,
		SubjectID: verified.Credential.SubjectID, ClientID: verified.Credential.ClientID, ExpiresAt: verified.ExpiresAt}, nil
}

func portalPost(ctx context.Context, transport *http.Transport, endpoint string, payload any, wantStatus int) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, portalRequestTimeout)
	defer cancel()
	data, err := json.Marshal(payload)
	if err != nil {
		return nil, errPortalResponse
	}
	defer clear(data)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(data))
	if err != nil {
		return nil, errPortalResponse
	}
	request.GetBody = nil
	request.Close = true
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := transport.RoundTrip(request)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("cannot reach the trusted Iori portal over HTTPS")
	}
	defer response.Body.Close()
	if response.StatusCode != wantStatus {
		return nil, portalStatusError(response.StatusCode)
	}
	contentType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" || len(response.Header.Values("Content-Type")) != 1 {
		return nil, errPortalResponse
	}
	data, err = io.ReadAll(io.LimitReader(response.Body, maxPortalJSON+1))
	if err != nil || len(data) > maxPortalJSON {
		clear(data)
		return nil, errPortalResponse
	}
	return data, nil
}

func decodePortalJSON(raw []byte, value any, required ...string) bool {
	if !utf8.Valid(raw) {
		return false
	}
	missing := make(map[string]struct{}, len(required))
	for _, field := range required {
		missing[field] = struct{}{}
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return false
	}
	for decoder.More() {
		token, err := decoder.Token()
		field, ok := token.(string)
		if _, expected := missing[field]; err != nil || !ok || !expected {
			return false
		}
		delete(missing, field)
		var text *string
		if decoder.Decode(&text) != nil || text == nil {
			return false
		}
	}
	token, err := decoder.Token()
	return err == nil && token == json.Delim('}') && len(missing) == 0 && json.Unmarshal(raw, value) == nil
}

func utcExpiry(raw string) (time.Time, bool) {
	expiry, err := time.Parse(time.RFC3339, raw)
	return expiry, err == nil && strings.HasSuffix(raw, "Z")
}

func randomLoginToken() string {
	var token [32]byte
	rand.Read(token[:])
	return base64.RawURLEncoding.EncodeToString(token[:])
}

func validLoginToken(raw string) bool {
	if len(raw) != 43 || strings.ContainsAny(raw, "\r\n") {
		return false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	return err == nil && len(decoded) == 32
}

func awaitLoginCallback(ctx context.Context, listener net.Listener, address url.URL, state string, session loginSession,
	noBrowser bool, diagnostics io.Writer) (string, error) {
	codes := make(chan string, 1)
	var accepted atomic.Bool
	server := &http.Server{
		ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second,
		MaxHeaderBytes: 4 << 10,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Referrer-Policy", "no-referrer")
			w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			code := validatedCallbackCode(r, address, state)
			if code == "" || ctx.Err() != nil || !accepted.CompareAndSwap(false, true) {
				http.Error(w, "Invalid or expired Iori login callback", http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			fmt.Fprintln(w, "Iori received the confirmation. Return to your terminal to check the sign-in result.")
			codes <- code
		}),
	}
	server.SetKeepAlivesEnabled(false)
	serveDone := make(chan struct{})
	go func() {
		_ = server.Serve(listener)
		close(serveDone)
	}()
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if server.Shutdown(closeCtx) != nil {
			_ = server.Close()
		}
	}()
	if _, err := fmt.Fprintf(diagnostics, "Open %s\nConfirm the browser sign-in with code %s.\n", session.VerificationURL, session.UserCode); err != nil {
		return "", errors.New("cannot display the Iori sign-in prompt")
	}
	if !noBrowser && !openLoginBrowser(ctx, session.VerificationURL) {
		fmt.Fprintln(diagnostics, "Open the displayed URL manually to continue.")
	}
	select {
	case code := <-codes:
		return code, nil
	case <-serveDone:
		return "", errors.New("Iori login loopback listener stopped")
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return "", errSessionExpired
		}
		return "", ctx.Err()
	}
}

func validatedCallbackCode(r *http.Request, address url.URL, state string) string {
	if r.Method != http.MethodGet || r.Host != address.Host || r.URL.IsAbs() || r.URL.RawPath != "" ||
		r.URL.Path != address.Path || len(r.RequestURI) > 512 || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		return ""
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	code, nonce := query["code"], query["state"]
	if err != nil || len(query) != 2 || len(code) != 1 || len(nonce) != 1 || !validLoginToken(code[0]) ||
		subtle.ConstantTimeCompare([]byte(nonce[0]), []byte(state)) != 1 {
		return ""
	}
	return code[0]
}

func openLoginBrowser(ctx context.Context, target string) bool {
	if ctx.Err() != nil {
		return false
	}
	var opener string
	switch runtime.GOOS {
	case "darwin":
		opener = "open"
	case "linux", "freebsd", "openbsd", "netbsd", "dragonfly":
		opener = "xdg-open"
	default:
		return false
	}
	command := exec.Command(opener, target)
	if command.Start() != nil {
		return false
	}
	go func() { _ = command.Wait() }()
	return true
}

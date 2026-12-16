// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package maintenancehttp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/google/uuid"
	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/wirejson"
)

// ClosePath is the only route exposed on the maintenance ingress.
const ClosePath = "/v1/vault-intents:close"

const (
	maxBody       = 8 << 10
	attemptBudget = 3 * time.Second
)

// Closer handles an attempt with the original operator token and server request ID.
type Closer interface {
	CloseIntent(context.Context, string, string, service.VaultIntentCloseInput) (*operation.Operation, error)
}

// Handler returns the complete maintenance handler. Mount it on a separate TLS
// server configured with dedicated ClientCAs, RequireAndVerifyClientCert and
// bounded header reads. Construct the closer with this contour as its admission.
func (c *Contour) Handler(closer Closer) (http.Handler, error) {
	if c == nil || (len(c.bindings) == 0 && !c.UsesOperatorTrustDomain()) || closer == nil {
		return nil, errors.New("maintenance HTTPS requires its contour and Vault intent closer")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.serve(w, r, closer)
	}), nil
}

func (c *Contour) serve(w http.ResponseWriter, r *http.Request, closer Closer) {
	now := time.Now()
	requestID := uuid.NewString()
	w.Header().Set("X-Request-Id", requestID)
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost || r.URL.Path != ClosePath {
		writeError(w, apierror.NotFound())
		return
	}
	if r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Header.Values("X-HTTP-Method-Override")) != 0 {
		writeError(w, apierror.Detail(codes.InvalidArgument, "BAD_REQUEST", "ambiguous request address", "fix_input", false))
		return
	}
	peer, ok := c.authenticate(r.TLS, now)
	if !ok {
		writeError(w, apierror.Authentication())
		return
	}
	bearer, ok := operatorBearer(r.Header)
	if !ok {
		writeError(w, apierror.Authentication())
		return
	}
	keys := r.Header.Values("Idempotency-Key")
	if len(keys) != 1 || keys[0] == "" || strings.ContainsAny(keys[0], " \t\r\n,") {
		writeError(w, apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/idempotencyKey", "FORMAT", "provide one valid idempotency key"))
		return
	}

	deadline := now.Add(attemptBudget)
	if peer.expiresAt.Before(deadline) {
		deadline = peer.expiresAt
	}
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	deadline, _ = ctx.Deadline()
	// A context deadline alone cannot stop a stalled request-body read.
	_ = http.NewResponseController(w).SetReadDeadline(deadline)
	input, err := readInput(w, r)
	if ctx.Err() != nil || !time.Now().Before(deadline) {
		writeError(w, apierror.Dependency())
		return
	}
	if err != nil {
		writeError(w, err)
		return
	}
	input.IdempotencyKey = keys[0]
	peer.environmentID, peer.intentID = input.EnvironmentID, input.IntentID
	ctx = context.WithValue(ctx, credentialKey{}, peer)
	op, err := closer.CloseIntent(ctx, bearer, requestID, input)
	if err != nil {
		writeError(w, err)
		return
	}
	if ctx.Err() != nil {
		writeError(w, apierror.Dependency())
		return
	}
	if op == nil {
		writeError(w, apierror.Internal())
		return
	}
	raw, err := protojson.Marshal(op)
	if err != nil {
		writeError(w, apierror.Internal())
		return
	}
	writeJSON(w, http.StatusOK, raw)
}

func operatorBearer(headers http.Header) (string, bool) {
	values := headers.Values("Authorization")
	if len(values) != 1 {
		return "", false
	}
	scheme, bearer, split := strings.Cut(values[0], " ")
	if !split || !strings.EqualFold(scheme, "Bearer") || bearer == "" || strings.ContainsAny(bearer, " \t\r\n,") {
		return "", false
	}
	return bearer, true
}

func readInput(w http.ResponseWriter, r *http.Request) (service.VaultIntentCloseInput, error) {
	var input service.VaultIntentCloseInput
	types := r.Header.Values("Content-Type")
	if len(types) != 1 || len(r.Header.Values("Content-Encoding")) != 0 {
		return input, unsupportedMediaType()
	}
	mediaType, params, err := mime.ParseMediaType(types[0])
	charset, hasCharset := params["charset"]
	if err != nil || mediaType != "application/json" || len(params) > 1 || (len(params) == 1 && (!hasCharset || !strings.EqualFold(charset, "utf-8"))) {
		return input, unsupportedMediaType()
	}
	body := http.MaxBytesReader(w, r.Body, maxBody)
	defer body.Close()
	raw, err := io.ReadAll(body)
	var limit *http.MaxBytesError
	if errors.As(err, &limit) {
		return input, apierror.Detail(codes.InvalidArgument, "PAYLOAD_TOO_LARGE", "request body exceeds 8 KiB", "fix_input", false)
	}
	if err != nil || !utf8.Valid(raw) {
		return input, wirejson.BadBody("", "FORMAT", "expected a UTF-8 JSON object")
	}
	fields := map[string]*string{
		"environmentId": &input.EnvironmentID,
		"intentId":      &input.IntentID,
		"reason":        &input.Reason,
		"ticketId":      &input.TicketID,
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return input, wirejson.BadBody("", "FORMAT", "expected a JSON object")
	}
	seen := make(map[string]bool, len(fields))
	for decoder.More() {
		token, err := decoder.Token()
		name, isString := token.(string)
		if err != nil || !isString {
			return input, wirejson.BadBody("", "FORMAT", "invalid JSON property")
		}
		field, known := fields[name]
		if !known {
			return input, wirejson.BadBody("", "UNKNOWN", "unknown JSON property")
		}
		if seen[name] {
			return input, wirejson.BadBody("/"+name, "DUPLICATE", "duplicate JSON property")
		}
		token, err = decoder.Token()
		value, isString := token.(string)
		if err != nil || !isString {
			return input, wirejson.BadBody("/"+name, "FORMAT", "expected a JSON string")
		}
		*field = value
		seen[name] = true
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return input, wirejson.BadBody("", "FORMAT", "invalid JSON object")
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return input, wirejson.BadBody("", "FORMAT", "body must contain one JSON object")
	}
	if len(seen) != len(fields) {
		return input, wirejson.BadBody("", "REQUIRED", "environmentId, intentId, reason and ticketId are required")
	}
	return input, nil
}

func unsupportedMediaType() error {
	return apierror.Detail(codes.InvalidArgument, "UNSUPPORTED_MEDIA_TYPE", "use one application/json content type with UTF-8", "fix_input", false)
}

func writeError(w http.ResponseWriter, err error) {
	classified := apierror.Exposed(err)
	if classified == nil {
		switch status.Code(err) {
		case codes.Unauthenticated:
			classified = apierror.Authentication()
		case codes.Canceled, codes.DeadlineExceeded, codes.Unavailable:
			classified = apierror.Dependency()
		default:
			classified = apierror.Internal()
		}
	}
	st := status.Convert(classified)
	reason := errorReason(st)
	httpCode := runtime.HTTPStatusFromCode(st.Code())
	switch reason {
	case "AUTHN_REQUIRED":
		w.Header().Set("WWW-Authenticate", `Bearer realm="iori", error="invalid_token"`)
	case "PAYLOAD_TOO_LARGE":
		httpCode = http.StatusRequestEntityTooLarge
	case "UNSUPPORTED_MEDIA_TYPE":
		httpCode = http.StatusUnsupportedMediaType
	}
	raw, err := protojson.Marshal(st.Proto())
	if err != nil {
		httpCode = http.StatusInternalServerError
		raw, _ = protojson.Marshal(status.Convert(apierror.Internal()).Proto())
	}
	writeJSON(w, httpCode, raw)
}

func errorReason(st *status.Status) string {
	for _, detail := range st.Details() {
		if info, ok := detail.(*errdetails.ErrorInfo); ok && info.Domain == apierror.Domain {
			return info.Reason
		}
	}
	return ""
}

func writeJSON(w http.ResponseWriter, code int, raw []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(append(raw, '\n'))
}

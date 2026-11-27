// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strings"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/google/uuid"
	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	maxBody       = 256 << 10
	attemptBudget = 3 * time.Second
)

var (
	envPath = regexp.MustCompile(`^/iori/v1/environments/[^/:]+(?::(validateSpec|replaceSpec))?$`)
	opPath  = regexp.MustCompile(`^/operations/[^/:]+(?::(cancel))?$`)
)

// New registers the generated handlers through the same edge used by the server.
func New(svc *service.Service, authority access.Authority, ceremonyAvailable bool) (http.Handler, error) {
	if svc == nil || authority == nil {
		return nil, errors.New("HTTP edge requires its service and credential authority")
	}
	mux := runtime.NewServeMux(
		runtime.WithMarshalerOption(runtime.MIMEWildcard, &gatewayJSON{}),
		runtime.WithErrorHandler(gatewayError),
		runtime.WithDisablePathLengthFallback(),
	)
	if err := ioriv1.RegisterEnvironmentServiceHandlerServer(context.Background(), mux, svc); err != nil {
		return nil, err
	}
	if err := operation.RegisterOperationServiceHandlerServer(context.Background(), mux, svc.Operations()); err != nil {
		return nil, err
	}
	applications := svc.Applications()
	if applications != nil {
		if err := ioriv1.RegisterApplicationServiceHandlerServer(context.Background(), mux, applications); err != nil {
			return nil, err
		}
	}
	return &edge{next: mux, authority: authority, ceremonyAvailable: ceremonyAvailable, reservationsEnabled: applications != nil}, nil
}

type edge struct {
	next                http.Handler
	authority           access.Authority
	ceremonyAvailable   bool
	reservationsEnabled bool
}

func (e *edge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	requestID := uuid.NewString()
	w.Header().Set("X-Request-Id", requestID)
	w.Header().Set("Cache-Control", "no-store")
	deadline := time.Now().Add(attemptBudget)
	shape, match := route(r.Method, r.URL.Path, e.reservationsEnabled)
	if !match {
		writeError(w, apierror.NotFound())
		return
	}
	if r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Header.Values("X-HTTP-Method-Override")) != 0 {
		writeError(w, apierror.Detail(codes.InvalidArgument, "BAD_REQUEST", "ambiguous request address", "fix_input", false))
		return
	}
	auth := r.Header.Values("Authorization")
	if len(auth) != 1 {
		writeError(w, apierror.Authentication())
		return
	}
	scheme, bearer, found := strings.Cut(auth[0], " ")
	if !found || !strings.EqualFold(scheme, "Bearer") || bearer == "" || strings.ContainsAny(bearer, " \t\r\n,") {
		writeError(w, apierror.Authentication())
		return
	}
	ctx, cancel := context.WithDeadline(access.WithTraceID(r.Context(), requestID), deadline)
	defer cancel()
	actor, err := e.authority.Authenticate(ctx, bearer)
	if errors.Is(err, access.ErrUnauthenticated) {
		writeError(w, apierror.Authentication())
		return
	}
	if err != nil {
		writeError(w, apierror.Dependency())
		return
	}
	if actor.SubjectID == "" || actor.ClientID == "" || !actor.ExpiresAt.After(time.Now()) {
		writeError(w, apierror.Authentication())
		return
	}
	if strings.HasPrefix(actor.SubjectID, "user:") && actor.Level < 1 {
		if !e.ceremonyAvailable {
			writeError(w, apierror.Authentication())
			return
		}
		w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_user_authentication", acr_values="1"`)
		writeError(w, status.Error(codes.Unauthenticated, "authentication level is insufficient"))
		return
	}
	authorized, cancelAuthorization := context.WithDeadline(ctx, actor.ExpiresAt)
	defer cancelAuthorization()
	raw, err := readBody(w, r, shape)
	if err != nil {
		writeError(w, err)
		return
	}
	var key string
	if r.URL.Path == "/iori/v1/applications" || r.URL.Path == "/iori/v1/environments" || strings.HasSuffix(r.URL.Path, ":replaceSpec") {
		values := r.Header.Values("Idempotency-Key")
		if len(values) == 1 {
			key = values[0]
		}
	}
	req := r.Clone(service.WithAttempt(authorized, actor, requestID, key, store.PublicAudience))
	req.Body = io.NopCloser(bytes.NewReader(raw))
	req.Header = http.Header{"Content-Type": {"application/json"}}
	e.next.ServeHTTP(w, req)
}

func route(method, path string, reservationsEnabled bool) (protoreflect.MessageDescriptor, bool) {
	if reservationsEnabled && method == http.MethodPost {
		switch path {
		case "/iori/v1/applications":
			return (*ioriv1.CreateApplicationRequest)(nil).ProtoReflect().Descriptor(), true
		case "/iori/v1/environments":
			return (*ioriv1.CreateEnvironmentRequest)(nil).ProtoReflect().Descriptor(), true
		}
	}
	if match := envPath.FindStringSubmatch(path); match != nil {
		switch match[1] {
		case "validateSpec":
			return (*ioriv1.ApplicationSpec)(nil).ProtoReflect().Descriptor(), method == http.MethodPost
		case "replaceSpec":
			return (*ioriv1.ReplaceSpecInput)(nil).ProtoReflect().Descriptor(), method == http.MethodPost
		default:
			return nil, method == http.MethodGet
		}
	}
	if match := opPath.FindStringSubmatch(path); match != nil {
		if match[1] == "cancel" {
			return nil, method == http.MethodPost
		}
		return nil, method == http.MethodGet
	}
	return nil, false
}

func readBody(w http.ResponseWriter, r *http.Request, shape protoreflect.MessageDescriptor) ([]byte, error) {
	if len(r.Header.Values("Content-Encoding")) != 0 {
		return nil, apierror.Detail(codes.InvalidArgument, "UNSUPPORTED_MEDIA_TYPE", "compressed bodies are not supported", "fix_input", false)
	}
	contentType := r.Header.Values("Content-Type")
	if shape != nil || r.ContentLength != 0 || len(contentType) != 0 {
		if len(contentType) != 1 {
			return nil, apierror.Detail(codes.InvalidArgument, "UNSUPPORTED_MEDIA_TYPE", "use one application/json content type", "fix_input", false)
		}
		mediaType, params, err := mime.ParseMediaType(contentType[0])
		charset, hasCharset := params["charset"]
		if err != nil || mediaType != "application/json" || len(params) > 1 || (len(params) == 1 && (!hasCharset || !strings.EqualFold(charset, "utf-8"))) {
			return nil, apierror.Detail(codes.InvalidArgument, "UNSUPPORTED_MEDIA_TYPE", "use application/json with UTF-8", "fix_input", false)
		}
	}
	body := http.MaxBytesReader(w, r.Body, maxBody)
	defer body.Close()
	raw, err := io.ReadAll(body)
	var limit *http.MaxBytesError
	if errors.As(err, &limit) {
		return nil, apierror.Detail(codes.InvalidArgument, "PAYLOAD_TOO_LARGE", "request body exceeds 256 KiB", "fix_input", false)
	}
	if err != nil {
		return nil, inputError("", "FORMAT", "request body is unreadable")
	}
	if shape == nil {
		raw = bytes.TrimSpace(raw)
		if len(raw) == 0 || (r.Method == http.MethodPost && bytes.Equal(raw, []byte("{}"))) {
			return raw, nil
		}
		return nil, inputError("", "UNKNOWN", "request body is not allowed")
	}
	return raw, strictJSON(raw, shape)
}

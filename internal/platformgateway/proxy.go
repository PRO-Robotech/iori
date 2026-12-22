// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apierror"
	metrics "github.com/PRO-Robotech/iori/internal/appmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/cliportal/portalroute"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/metricsgrant"
	"github.com/PRO-Robotech/iori/internal/wirejson"
	workloadusage "github.com/PRO-Robotech/iori/internal/workloadusage/contract"
	"github.com/google/uuid"
	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
)

var (
	ErrRateLimited    = errors.New("gateway request rate limited")
	ErrUnauthorized   = errors.New("gateway authentication failed")
	ErrForbidden      = errors.New("gateway permission denied")
	ErrNotFound       = errors.New("gateway resource not found")
	ErrStepUp         = errors.New("gateway authentication level insufficient")
	ErrUnavailable    = errors.New("gateway dependency unavailable")
	ErrInvalidRequest = errors.New("gateway invalid request")
)

// Authorizer admits protected requests before any exchange with their backend.
// Its request contains only the headers permitted for the selected route.
type Authorizer interface {
	Authorize(context.Context, Route, *http.Request) (Authorization, error)
}

// Upstream configures the private HTTPS origin, trusted CA pool and optional
// client credential for one backend.
type Upstream struct {
	GrantAccounts ioriclient.ProjectGrantAccounts
	Origin        string
	TLS           *tls.Config
}

// Gateway serves the allowlisted Iori and Kaname surfaces behind Envoy.
type Gateway struct {
	hosts     Hosts
	upstreams map[Backend]*upstreamProxy
	authorize Authorizer
	metrics   *MetricsAdmission
}

type upstreamProxy struct {
	*httputil.ReverseProxy
	grantAccounts ioriclient.ProjectGrantAccounts
	target        *url.URL
	transport     *upstreamTransport
}

type requestRouteKey struct{}

const (
	clientIPHeader     = "X-Iori-Gateway-Client-Ip"
	forwardedForHeader = "X-Forwarded-For"
	revisionViewHeader = portalroute.ViewHeader
	idempotencyHeader  = "Idempotency-Key"

	dialTimeout = 5 * time.Second
)

// New requires a dedicated listener reachable only by the trusted Envoy edge.
// Envoy must set X-Iori-Gateway-Client-IP from the direct peer on Login routes.
func New(hosts Hosts, upstreams map[Backend]Upstream, authorize Authorizer) (*Gateway, error) {
	if authorize == nil {
		return nil, errors.New("platform gateway requires an authorizer")
	}
	if !validGatewayHosts(hosts) {
		return nil, errors.New("platform gateway requires distinct canonical public authorities and Kaname port 9096")
	}

	backends := [...]Backend{Iori, Login, Issuer, Catalog}
	if len(upstreams) != len(backends) {
		return nil, errors.New("platform gateway requires exactly four upstreams")
	}
	gateway := &Gateway{hosts: hosts, upstreams: make(map[Backend]*upstreamProxy, len(backends)), authorize: authorize}
	for _, backend := range backends {
		proxy, err := newUpstreamProxy(upstreams[backend], backend)
		if err != nil {
			return nil, fmt.Errorf("platform gateway %s: %w", backend, err)
		}
		gateway.upstreams[backend] = proxy
	}
	return gateway, nil
}

func validGatewayHosts(hosts Hosts) bool {
	seen := make(map[string]bool, 4)
	for _, authority := range [...]string{hosts.Primary, hosts.Registration, hosts.Vault, hosts.Kaname} {
		origin := "https://" + authority
		normalized, err := ioriclient.NormalizeOrigin(origin)
		if err != nil || normalized != origin || seen[authority] {
			return false
		}
		seen[authority] = true
	}
	return strings.HasSuffix(hosts.Kaname, ":9096")
}

func newUpstreamProxy(upstream Upstream, backend Backend) (*upstreamProxy, error) {
	if a := upstream.GrantAccounts; a != (ioriclient.ProjectGrantAccounts{}) && (backend != Catalog || !a.Valid()) {
		return nil, errors.New("project grants require distinct installed reader and controller IDs on the Kaname catalog")
	}
	normalized, err := ioriclient.NormalizeOrigin(upstream.Origin)
	if err != nil {
		return nil, errors.New("upstream requires an HTTPS origin")
	}
	target, err := url.Parse(normalized)
	if err != nil {
		return nil, errors.New("invalid upstream origin")
	}
	cfg := upstream.TLS
	if cfg == nil || cfg.RootCAs == nil || cfg.InsecureSkipVerify {
		return nil, errors.New("upstream requires a verified TLS server certificate")
	}
	host := target.Hostname()
	if cfg.ServerName != "" && cfg.ServerName != host {
		return nil, errors.New("upstream TLS server name must match its origin")
	}
	minVersion := max(cfg.MinVersion, tls.VersionTLS12)
	if minVersion > tls.VersionTLS13 || (cfg.MaxVersion != 0 && cfg.MaxVersion < minVersion) {
		return nil, errors.New("upstream requires TLS 1.2 or newer")
	}

	protocols := new(http.Protocols)
	// Go's HTTP/2 frame tracing can log credential headers under GODEBUG.
	protocols.SetHTTP1(true)
	transport := &http.Transport{
		Protocols:   protocols,
		DialContext: (&net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig: &tls.Config{
			ServerName:           host,
			MinVersion:           minVersion,
			MaxVersion:           cfg.MaxVersion,
			RootCAs:              cfg.RootCAs.Clone(),
			Certificates:         slices.Clone(cfg.Certificates),
			GetClientCertificate: cfg.GetClientCertificate,
		},
		TLSHandshakeTimeout:    dialTimeout,
		ResponseHeaderTimeout:  25 * time.Second,
		IdleConnTimeout:        30 * time.Second,
		MaxIdleConnsPerHost:    16,
		MaxResponseHeaderBytes: 64 << 10,
		DisableCompression:     true,
	}
	writes := transport.Clone()
	writes.DisableKeepAlives = true
	exchange := &upstreamTransport{reads: transport, writes: writes}
	proxy := &httputil.ReverseProxy{
		Transport: exchange,
		ErrorLog:  log.New(io.Discard, "", 0),
		Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(target)
			p.Out.Host = p.In.Host
			p.Out.URL.RawQuery = p.In.URL.RawQuery
			p.Out.GetBody = nil
			if backend == Login {
				p.Out.Header.Set(forwardedForHeader, p.In.Header.Get(forwardedForHeader))
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Del(metricsgrant.Header)
			if resp.StatusCode == http.StatusSwitchingProtocols {
				return ErrUnavailable
			}
			route := responseRoute(resp)
			if !allowsBrowserCookies(route) {
				resp.Header.Del("Set-Cookie")
			}
			if route.Name == databaseRegistrationRoute {
				resp.Header.Set("Cache-Control", "no-store")
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, _ error) {
			writeGatewayFailure(w, routeFromContext(r.Context()), ErrUnavailable)
		},
	}
	return &upstreamProxy{ReverseProxy: proxy, target: target, transport: exchange, grantAccounts: upstream.GrantAccounts}, nil
}

type upstreamTransport struct {
	reads, writes *http.Transport
}

func (t *upstreamTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == http.MethodGet {
		return t.reads.RoundTrip(r)
	}
	// A separate connection avoids any transport replay of a write after
	// an ambiguous failure on a reused connection.
	return t.writes.RoundTrip(r)
}

func (t *upstreamTransport) CloseIdleConnections() {
	t.reads.CloseIdleConnections()
	t.writes.CloseIdleConnections()
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL == nil || r.Method == http.MethodConnect || r.URL.Scheme != "" || r.URL.Host != "" ||
		r.URL.User != nil || r.URL.Opaque != "" || r.URL.Fragment != "" || r.URL.RawPath != "" || r.URL.ForceQuery {
		writeGatewayFailure(w, Route{}, ErrInvalidRequest)
		return
	}

	route, matched := Match(g.hosts, r)
	if !matched {
		writeGatewayFailure(w, Route{}, ErrNotFound)
		return
	}
	var query url.Values
	if route.Name == applicationMetricsRoute {
		// Only the path selects the environment. The bounded public query
		// contains a signal and window, never a tenant or backend selector.
		if !route.bindApplicationMetrics(r.URL.RawQuery) {
			writeGatewayFailure(w, route, ErrInvalidRequest)
			return
		}
	} else {
		var err error
		query, err = url.ParseQuery(r.URL.RawQuery)
		if err != nil {
			writeGatewayFailure(w, route, ErrInvalidRequest)
			return
		}
	}

	if route.Name == registrationRecoveryRoute {
		var err error
		route.registrationClaim, err = readRegistrationRecoveryClaim(w, r)
		if err != nil {
			writeGatewayFailure(w, route, err)
			return
		}
	}

	headers, err := gatewayHeaders(route, r)
	if err != nil {
		writeGatewayFailure(w, route, err)
		return
	}
	if route.Name == applicationMetricsRoute && !emptyRequestBody(r, headers) {
		writeGatewayFailure(w, route, ErrInvalidRequest)
		return
	}
	if route.Name == teamMemberRoute && !validTeamMemberRequest(r, headers) {
		writeGatewayFailure(w, route, ErrInvalidRequest)
		return
	}
	if route.Name == projectGrantsRoute {
		if !validProjectGrantsRequest(r, headers) {
			writeGatewayFailure(w, route, ErrInvalidRequest)
			return
		}
		if r.URL.RawQuery != "" {
			lookup, ok := ioriclient.ParseWorkloadGrantLookup(projectGrantsID(r), r.URL.RawQuery)
			if !ok {
				writeGatewayFailure(w, route, ErrInvalidRequest)
				return
			}
			route.workloadGrant = &lookup
		}
	}
	if route.Name == databaseRegistrationRoute {
		if !validDatabaseRegistrationRequest(r, query, headers) {
			writeGatewayFailure(w, route, ErrInvalidRequest)
			return
		}
		headers.Set("Cache-Control", "no-cache, no-store")
	}
	forward := r.WithContext(context.WithValue(r.Context(), requestRouteKey{}, route))
	forward.Header = headers
	forward.Trailer = nil
	if route.Name == applicationMetricsRoute {
		forward.Body, forward.GetBody = http.NoBody, nil
	}
	if route.Protected {
		ctx := access.WithTraceID(forward.Context(), rand.Text())
		admission, err := authorizeRequest(ctx, g.authorize, route, forward)
		if err != nil {
			writeGatewayFailure(w, route, err)
			return
		}
		if route.Name == applicationMetricsRoute && (forward.Body != http.NoBody || forward.GetBody != nil ||
			!emptyRequestBody(forward, forward.Header)) {
			writeGatewayFailure(w, route, ErrForbidden)
			return
		}
		if route.Name == applicationMetricsRoute && g.metrics != nil {
			forward.Header.Del(metricsgrant.Header)
			if exact, ok := admission.confirmed(); ok {
				proof, err := g.metrics.issue(ctx, exact)
				if err != nil {
					writeGatewayFailure(w, route, err)
					return
				}
				forward.Header.Set(metricsgrant.Header, proof)
			} else if admission.outcome != visibilityOnly {
				writeGatewayFailure(w, route, ErrForbidden)
				return
			}
		}
	}
	upstream := g.upstreams[route.Backend]
	if route.Name == teamMemberRoute {
		upstream.serveTeamMember(w, forward, route)
		return
	}
	if route.Name == projectGrantsRoute {
		upstream.serveProjectGrants(w, forward, route)
		return
	}
	upstream.ServeHTTP(w, forward)
}

func (route *Route) bindApplicationMetrics(raw string) bool {
	query, ok := metrics.ParseQuery(raw)
	if !ok || !query.Valid(time.Now()) {
		return false
	}
	route.metrics = query
	return true
}

// A bodyless HTTP/2 request can still carry a reader at EOF. Inspect one
// byte even when the declared length is zero and reject read failures.
func emptyRequestBody(r *http.Request, headers http.Header) bool {
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(headers.Values("Content-Encoding")) != 0 {
		return false
	}
	if r.Body == nil || r.Body == http.NoBody {
		return true
	}
	var firstByte [1]byte
	_, err := io.ReadFull(r.Body, firstByte[:])
	return err == io.EOF
}

// CloseIdleConnections releases the private connections held between requests.
func (g *Gateway) CloseIdleConnections() {
	for _, proxy := range g.upstreams {
		proxy.transport.CloseIdleConnections()
	}
}

func responseRoute(resp *http.Response) Route {
	if resp.Request == nil {
		return Route{}
	}
	return routeFromContext(resp.Request.Context())
}

func routeFromContext(ctx context.Context) Route {
	route, _ := ctx.Value(requestRouteKey{}).(Route)
	return route
}

func gatewayHeaders(route Route, r *http.Request) (http.Header, error) {
	// Start with an allowlist. In particular, external identity, forwarding,
	// gRPC metadata and proxy credential headers never reach either backend.
	input := make(http.Header, len(r.Header))
	for name, values := range r.Header {
		key := http.CanonicalHeaderKey(name)
		input[key] = append(input[key], values...)
	}
	if len(input.Values("Upgrade")) != 0 || len(input.Values("X-HTTP-Method-Override")) != 0 {
		return nil, ErrInvalidRequest
	}

	if route.Name == registrationRecoveryRoute {
		if _, err := registrationRecoveryBearer(route.registrationClaim, input); err != nil {
			return nil, err
		}
	}

	out := make(http.Header)
	copyHeaders(out, input, "Accept", "Accept-Encoding", "Accept-Language", "Cache-Control", "Content-Type",
		"Content-Encoding", "Origin", "Pragma", "Referer", "User-Agent")
	if allowsBrowserCookies(route) {
		copyHeaders(out, input, "Cookie")
	}
	if route.Name == portalroute.Status || route.Name == portalroute.Catalog {
		copyHeaders(out, input, revisionViewHeader)
	}
	if route.browserPageToken {
		copyHeaders(out, input, portalroute.CursorHeader)
	}
	if route.Backend == Iori && route.Protected {
		copyIoriHeaders(out, input, route, r.URL.RawQuery)
	}
	if route.Protected || route.Name == "KanameIssuer_Token" {
		copyHeaders(out, input, "Authorization")
	}
	if connectionOverridesInput(input, out) {
		return nil, ErrInvalidRequest
	}
	if route.Protected && !hasAuthorization(out, "Bearer") {
		return nil, ErrUnauthorized
	}
	if route.Name == "KanameIssuer_Token" && len(out.Values("Authorization")) != 0 {
		// A malformed Basic credential must not turn into a credential-free grant.
		if !hasAuthorization(out, "Basic") {
			return nil, ErrInvalidRequest
		}
	}
	if route.Backend == Login {
		values := input.Values(clientIPHeader)
		if len(values) != 1 {
			return nil, ErrInvalidRequest
		}
		ip, err := netip.ParseAddr(values[0])
		if err != nil || ip.Zone() != "" {
			return nil, ErrInvalidRequest
		}
		out.Set(forwardedForHeader, ip.String())
	}
	return out, nil
}

func copyHeaders(dst, src http.Header, names ...string) {
	for _, name := range names {
		key := http.CanonicalHeaderKey(name)
		if values, ok := src[key]; ok {
			dst[key] = values
		}
	}
}

func copyIoriHeaders(dst, src http.Header, route Route, query string) {
	if route.Name == "ApplicationService_EnrollWorkloadIdentity" || route.registrationClaim {
		copyHeaders(dst, src, wirejson.RegistrationAuthorizationHeader)
	}
	if route.registrationClaim {
		copyHeaders(dst, src, idempotencyHeader)
	}
	switch route.Name {
	case workloadUsageRoute:
		if values := src.Values("Prefer"); len(values) == 1 && values[0] == workloadusage.IOPreference {
			dst.Set("Prefer", workloadusage.IOPreference)
		}
	case "EnvironmentService_ValidateSpec", "EnvironmentService_ReplaceSpec",
		"SecretService_Create", "SecretService_Update", "SecretService_Delete", "SecretService_ReadValue",
		"ConfigService_Create", "ConfigService_Update", "ConfigService_Delete":
		copyHeaders(dst, src, wirejson.VaultAuthorizationHeader)
	case "ConfigService_Get":
		if query == "includeValues=true" {
			copyHeaders(dst, src, wirejson.VaultAuthorizationHeader)
		}
	}
	switch route.Name {
	case "ApplicationService_Create", "ApplicationService_ConfirmRegistration", "ApplicationService_EnrollWorkloadIdentity",
		"EnvironmentService_ApproveDatabaseMigration",
		"EnvironmentService_Create", "EnvironmentService_Delete", "EnvironmentService_ConfirmRegistration", "EnvironmentService_ReplaceSpec", "EnvironmentService_AssignController",
		"SecretService_Create", "SecretService_ConfirmRegistration", "SecretService_Update", "SecretService_Delete",
		"ConfigService_Create", "ConfigService_ConfirmRegistration", "ConfigService_Update", "ConfigService_Delete":
		copyHeaders(dst, src, idempotencyHeader)
	}
}

func connectionOverridesInput(input, out http.Header) bool {
	for _, name := range [...]string{"Connection", "Proxy-Connection"} {
		for _, options := range input.Values(name) {
			for option := range strings.SplitSeq(options, ",") {
				key := http.CanonicalHeaderKey(strings.TrimSpace(option))
				switch key {
				case "Upgrade", "Host", "Content-Length", clientIPHeader:
					return true
				}
				if _, forwarded := out[key]; forwarded {
					return true
				}
			}
		}
	}
	return false
}

func hasAuthorization(headers http.Header, scheme string) bool {
	values := headers.Values("Authorization")
	if len(values) != 1 {
		return false
	}
	prefix, credential, ok := strings.Cut(values[0], " ")
	return ok && strings.EqualFold(prefix, scheme) && credential != "" && !strings.ContainsAny(credential, " \t\r\n,")
}

func allowsBrowserCookies(route Route) bool {
	if route.Backend == Login {
		return true
	}
	switch route.Name {
	case "CLILogin_ViewSession", "CLILogin_ApproveSession", "CLILogin_OAuthCallback",
		portalroute.RevisionView, portalroute.RevisionSignIn, portalroute.Status, "KanameIssuer_Authorize",
		portalroute.View, portalroute.SignIn, portalroute.Catalog:
		return true
	}
	return false
}

func writeGatewayFailure(w http.ResponseWriter, route Route, err error) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Request-Id", uuid.NewString())
	var classified error
	var httpCode int
	switch {
	case errors.Is(err, ErrRateLimited):
		classified = apierror.RateLimited(0)
	case errors.Is(err, ErrUnauthorized):
		classified = apierror.Authentication()
		w.Header().Set("WWW-Authenticate", `Bearer realm="iori", error="invalid_token"`)
	case errors.Is(err, ErrForbidden):
		classified = apierror.Forbidden()
	case errors.Is(err, ErrNotFound):
		classified = apierror.NotFound()
	case errors.Is(err, ErrStepUp):
		classified = apierror.InsufficientAuthentication()
		acr := "1"
		if route.registrationClaim || route.workloadGrant != nil || (route.Backend == Catalog && catalogPermissions[route.Name].level == 2) {
			acr = "2"
		}
		w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_user_authentication", acr_values="`+acr+`"`)
	case errors.Is(err, errMultipleWorkloadGrants):
		httpCode = http.StatusConflict
		classified = apierror.Detail(codes.FailedPrecondition, "AMBIGUOUS_WORKLOAD_GRANT", "multiple matching workload grants require an explicit binding ID", "fix_input", false)
	case errors.Is(err, errRecoveryBodyTooLarge):
		httpCode = http.StatusRequestEntityTooLarge
		classified = apierror.Detail(codes.InvalidArgument, "PAYLOAD_TOO_LARGE", "request body exceeds 256 KiB", "fix_input", false)
	case errors.Is(err, errRecoveryContentEncoding):
		httpCode = http.StatusUnsupportedMediaType
		classified = apierror.Detail(codes.InvalidArgument, "UNSUPPORTED_MEDIA_TYPE", "compressed bodies are not supported", "fix_input", false)
	case errors.Is(err, ErrInvalidRequest):
		classified = apierror.Detail(codes.InvalidArgument, "BAD_REQUEST", "ambiguous request address", "fix_input", false)
	default:
		classified = apierror.Dependency()
	}
	st := status.Convert(classified)
	body := st.Proto()
	raw, err := (protojson.MarshalOptions{EmitDefaultValues: len(body.Details) == 0}).Marshal(body)
	if err != nil {
		http.Error(w, "required dependency is unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if httpCode == 0 {
		httpCode = runtime.HTTPStatusFromCode(st.Code())
	}
	w.WriteHeader(httpCode)
	_, _ = w.Write(append(raw, '\n'))
}

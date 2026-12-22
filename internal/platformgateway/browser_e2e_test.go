// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	metrics "github.com/PRO-Robotech/iori/internal/appmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/cliportal"
	"github.com/PRO-Robotech/iori/internal/cliportal/portalroute"
	"github.com/PRO-Robotech/iori/internal/metricsgrant"
)

const (
	consoleTestHost   = "console.example.test"
	consoleTestOrigin = "https://" + consoleTestHost
	consoleTestClient = "oic-00000000000000008"
	consoleTestToken  = "fixture-confidential-browser-token"
	consoleTestPage   = "/console/environments/" + routeTestEnvironment + "/metrics/"
)

type consoleLogin struct {
	identity cliportal.Identity
	revoked  bool
}

func (a *consoleLogin) BuildAuthorizationURL(state, challenge, acr string) (string, error) {
	if acr != "2" || len(challenge) != 43 {
		return "", cliportal.ErrInvalidCredential
	}
	return "https://kaname.example.test/iam/v1/authorize?state=" + state, nil
}
func (a *consoleLogin) Exchange(_ context.Context, code, verifier, acr string) (cliportal.AccessGrant, error) {
	if code != "fixture-code" || len(verifier) != 43 || acr != "2" {
		return cliportal.AccessGrant{}, cliportal.ErrInvalidCredential
	}
	return cliportal.AccessGrant{AccessToken: consoleTestToken, Identity: a.identity}, nil
}
func (a *consoleLogin) Verify(_ context.Context, bearer, acr string) (cliportal.Identity, error) {
	if a.revoked || acr != "2" || bearer != consoleTestToken {
		return cliportal.Identity{}, cliportal.ErrInvalidCredential
	}
	return a.identity, nil
}

type consolePeer struct {
	handler http.Handler
	cookie  *http.Cookie
}

func (b *consolePeer) do(t *testing.T, method, target, proof string, status int, add ...string) *httptest.ResponseRecorder {
	t.Helper()
	r := gatewayTestRequest(method, consoleTestHost, target, nil).WithContext(t.Context())
	r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
	if b.cookie != nil {
		r.AddCookie(b.cookie)
	}
	if method == http.MethodPost {
		r.Header.Set("Origin", consoleTestOrigin)
		r.Header.Set(clientIPHeader, "192.0.2.38")
	}
	if proof != "" {
		r.Header.Set(portalroute.ViewHeader, proof)
	}
	for i := 0; i < len(add); i += 2 {
		r.Header.Add(add[i], add[i+1])
	}
	w := httptest.NewRecorder()
	b.handler.ServeHTTP(w, r)
	if w.Code != status || strings.Contains(w.Body.String(), consoleTestToken) || w.Header().Get(metricsgrant.Header) != "" ||
		w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-From-Api") != "" {
		t.Fatalf("%s %s got %d, want %d, or leaked a private response", method, r.URL.Path, w.Code, status)
	}
	return w
}

func (b *consolePeer) signIn(t *testing.T, page string) {
	t.Helper()
	w := b.do(t, http.MethodGet, page, "", 200)
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].Domain != "" {
		t.Fatal("expected one secure host-only cookie")
	}
	b.cookie = cookies[0]
	w = b.do(t, http.MethodPost, page, "", 200)
	var start struct{ AuthorizationURL string }
	if json.Unmarshal(w.Body.Bytes(), &start) != nil {
		t.Fatal("missing authorization URL")
	}
	u, err := url.Parse(start.AuthorizationURL)
	if err != nil || u.Query().Get("state") == "" {
		t.Fatal("missing OAuth state")
	}
	cb := cliportal.BrowserOAuthCallbackPath + "?code=fixture-code&state=" + u.Query().Get("state")
	if b.do(t, http.MethodGet, cb, "", 303).Header().Get("Location") != page {
		t.Fatal("lost the selected page")
	}
	b.do(t, http.MethodGet, cb, "", 404)
}

func (b *consolePeer) proof(t *testing.T, page string) string {
	t.Helper()
	body := b.do(t, http.MethodGet, page, "", 200).Body.String()
	match := regexp.MustCompile(`data-view="([A-Za-z0-9_-]{43})"`).FindStringSubmatch(body)
	if len(match) != 2 {
		t.Fatal("missing browser view proof")
	}
	return match[1]
}

func TestBrowserReadsSignedMetricsThroughGateway(t *testing.T) {
	auth := policyUser()
	actor := access.Actor{SubjectID: "user:usr-00000000000000005", ClientID: consoleTestClient, AccountID: "acc-00000000000000006",
		DirectAudience: "https://" + routeTestHosts.Primary, Level: 2, ExpiresAt: time.Now().UTC().Add(5 * time.Minute).Truncate(time.Second)}
	auth.actor = actor
	auth.allowObject, auth.allow = "iori_environment:"+routeTestEnvironment, metricsgrant.Action
	issuer := &consoleLogin{identity: cliportal.Identity{SubjectID: actor.SubjectID, ClientID: actor.ClientID, AccountID: actor.AccountID,
		Audience: actor.DirectAudience, ACR: "2", ExpiresAt: actor.ExpiresAt}}
	var trust metricsgrant.Trust
	var public ed25519.PublicKey
	var calls atomic.Int32
	var unavailable atomic.Bool
	cli := policyUser()
	cli.authError = access.ErrUnauthenticated
	profile, err := cliportal.NewBrowserProfile(consoleTestOrigin, cliportal.PostgresSessionBinding{
		InstallationID: "browser-installation", Issuer: "https://" + routeTestHosts.Kaname, Audience: actor.DirectAudience, ClientID: actor.ClientID,
	})
	if err != nil {
		t.Fatal(err)
	}
	api, err := BrowserAPI(*profile, http.NotFoundHandler(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		q, parsed := metrics.ParseQuery(r.URL.RawQuery)
		ctx, admitted := metricsgrant.Relay(r.Context(), r, actor, q)
		raw, relayed, forwarded := metricsgrant.Forward(ctx, trust, q, time.Now())
		proof, valid := metricsgrant.Verify(raw, trust, public, time.Now())
		if !parsed || q.Step != 60 || q.End-q.Start != 900 || !admitted || !forwarded || !valid || proof != relayed ||
			proof.Target != browserTestMetricsTarget || proof.Subject != actor.SubjectID || proof.ActorAccount != actor.AccountID ||
			proof.ClientID != actor.ClientID || r.URL.Path != metricsPath || r.Header.Get("Authorization") != "Bearer "+consoleTestToken ||
			r.Header.Get(browserProfileHeader) != "" || r.Header.Get("Cookie") != "" || r.Header.Get(portalroute.ViewHeader) != "" ||
			r.Header.Get("X-Account-Id") != "" || r.Header.Get("X-Forwarded-For") != "" {
			t.Error("wrong authority, peer, signal, window, proof, or browser headers on protected upstream")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set(metricsgrant.Header, raw)
		w.Header().Set("X-From-Api", "private")
		w.Header().Set("Set-Cookie", "__Host-iori-revision=api; Secure; Path=/")
		w.Header().Set("Content-Type", "application/json")
		if unavailable.Load() {
			w.WriteHeader(503)
			return
		}
		fmt.Fprintf(w, `{"metric":%q,"start":%d,"end":%d,"step":60,"samples":[{"timestamp":%d,"value":7}],"coverage":[{"start":%d,"end":%d}]}`,
			q.Metric, q.Start, q.End, q.Start+60, q.Start, q.End)
	}), func() bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	g, trust, public := newBrowserTestGateway(t, NewPolicy(cli, nil), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(browserProfileHeader) != browserProfileValue {
			t.Error("missing browser selection on private API hop")
		}
		api.ServeHTTP(w, r)
	}))
	sessions, err := cliportal.NewSessionStore(profile.Session)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := g.withBrowser(consoleTestOrigin, consoleTestClient, sessions, issuer, auth)
	if err != nil {
		t.Fatal(err)
	}
	b := consolePeer{handler: handler}
	page := consoleTestPage + metrics.RequestRate
	other := consoleTestPage + metrics.HTTP5xxRate
	b.signIn(t, page)
	first := b.proof(t, page)
	second := b.proof(t, other)
	b.do(t, http.MethodGet, page+"/catalog", "", 401)
	b.do(t, http.MethodGet, other+"/catalog", first, 401)
	b.do(t, http.MethodGet, strings.Replace(page, routeTestEnvironment, "ien-00000000000000009", 1)+"/catalog", first, 401)
	b.do(t, http.MethodGet, page+"/catalog?step=15", first, 404)
	for _, header := range []string{"Authorization", browserProfileHeader, metricsgrant.Header, portalroute.CursorHeader} {
		b.do(t, http.MethodGet, page+"/catalog", first, 400, header, "spoofed")
	}
	b.do(t, http.MethodGet, cliportal.KanameOAuthCallbackPath+"?code=c&state=s", "", 404)
	b.do(t, http.MethodGet, metricsPath, "", 404)
	if calls.Load() != 0 || len(auth.queries) != 0 {
		t.Fatal("invalid browser input reached the API or policy")
	}
	for _, tc := range []struct{ path, proof, signal string }{{page, first, metrics.RequestRate}, {other, second, metrics.HTTP5xxRate}} {
		view := b.do(t, http.MethodGet, tc.path+"/catalog", tc.proof, 200, "X-Account-Id", "foreign")
		if !strings.Contains(view.Body.String(), `"metric":"`+tc.signal+`"`) || !strings.Contains(view.Body.String(), `"value":7`) ||
			view.Header().Get("Set-Cookie") != "" {
			t.Fatal("unexpected browser projection or API cookie")
		}
	}
	if calls.Load() != 2 || len(auth.queries) != 2 || cli.token != "" || auth.token != consoleTestToken {
		t.Fatal("browser reads used wrong policy")
	}
	r := gatewayTestRequest(http.MethodGet, routeTestHosts.Primary, metricsPath+"?"+metricsQueryString(metrics.Query{
		Metric: metrics.RequestRate, Start: time.Now().Unix() - 900, End: time.Now().Unix(), Step: 60}), nil)
	r.Header.Set("Authorization", "Bearer "+consoleTestToken)
	r.Header.Set(browserProfileHeader, browserProfileValue)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != 401 || cli.token != consoleTestToken || calls.Load() != 2 {
		t.Fatal("external bearer acquired browser policy")
	}
	auth.allow = "v_readenvironment"
	b.do(t, http.MethodGet, page+"/catalog", first, 403)
	auth.allow = metricsgrant.Action
	auth.actor.AccountID = "acc-00000000000000007"
	b.do(t, http.MethodGet, page+"/catalog", first, 401)
	if calls.Load() != 2 {
		t.Fatal("visibility or changed identity generated a signed read")
	}
	auth.actor = actor
	if b.cookie == nil {
		t.Fatal("missing session cookie")
	}
	b.cookie = nil
	b.signIn(t, page)
	upToDate := b.proof(t, page)
	unavailable.Store(true)
	b.do(t, http.MethodGet, page+"/catalog", upToDate, 503)
	issuer.revoked = true
	b.do(t, http.MethodGet, page+"/catalog", upToDate, 401)
	issuer.revoked = false
	b.do(t, http.MethodGet, page+"/catalog", upToDate, 401)
	if calls.Load() != 3 {
		t.Fatal("revoked session or outage retried a protected upstream")
	}
}

func TestBrowserClientIPControlsSignInQuota(t *testing.T) {
	auth := policyUser()
	g, _, _ := newBrowserTestGateway(t, NewPolicy(auth, nil), http.NotFoundHandler())
	profile, err := cliportal.NewBrowserProfile(consoleTestOrigin, cliportal.PostgresSessionBinding{
		InstallationID: "browser-installation", Issuer: "https://" + routeTestHosts.Kaname,
		Audience: "https://" + routeTestHosts.Primary, ClientID: consoleTestClient,
	})
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := cliportal.NewSessionStore(profile.Session)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := g.withBrowser(consoleTestOrigin, consoleTestClient, sessions, &consoleLogin{}, auth)
	if err != nil {
		t.Fatal(err)
	}
	b := consolePeer{handler: handler}
	page := consoleTestPage + metrics.RequestRate
	b.cookie = b.do(t, http.MethodGet, page, "", 200).Result().Cookies()[0]
	post := func(want int, headers ...string) {
		t.Helper()
		r := gatewayTestRequest(http.MethodPost, consoleTestHost, page, nil).WithContext(t.Context())
		r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
		r.RemoteAddr = "192.0.2.100:8443"
		r.Header.Set("Origin", consoleTestOrigin)
		r.Header.Set("X-Forwarded-For", "203.0.113.20")
		r.AddCookie(b.cookie)
		for i := 0; i < len(headers); i += 2 {
			r.Header.Add(headers[i], headers[i+1])
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want || r.RemoteAddr != "192.0.2.100:8443" {
			t.Fatalf("status %d, want %d, original peer %q", w.Code, want, r.RemoteAddr)
		}
	}
	const first, second = "192.0.2.1", "192.0.2.2"
	post(400)
	post(400, clientIPHeader, "")
	post(400, clientIPHeader, first+", "+second)
	post(400, clientIPHeader, "fe80::3%eth0")
	post(400, clientIPHeader, first, clientIPHeader, second)
	post(400, clientIPHeader, first, "Connection", clientIPHeader)
	for range 20 {
		post(200, clientIPHeader, first)
	}
	post(429, clientIPHeader, "::ffff:"+first)
	post(200, clientIPHeader, second)
}

func TestBrowserAPIQuerySelectors(t *testing.T) {
	for _, tc := range []struct {
		name, valid string
		invalid     []string
	}{
		{"ApplicationService_List", "pageSize=25&projectId=project", []string{
			"pageSize=25", "pageSize=25&projectId=", "pageSize=25&projectId=p%2Fq", "pageSize=25&projectId=p&projectId=q",
			"pageSize=26&projectId=project", "pageSize=25&pageToken=&projectId=p", "projectId=p&pageSize=25",
		}},
		{"EnvironmentService_List", "applicationId=" + routeTestApplication + "&pageSize=25", []string{
			"pageSize=25", "applicationId=project&pageSize=25", "applicationId=" + routeTestApplication + "&pageSize=25&projectId=p",
		}},
		{"EnvironmentService_ListSpecRevisions", "pageSize=25", []string{"pageSize=250", "pageSize=25&revision=1"}},
		{"EnvironmentService_ListAuditEvents", "pageSize=25", []string{"pageSize=1", "pageSize=25&subject=u"}},
		{"EnvironmentService_GetRevisionStatus", "revision=7", []string{"revision=07", "revision=0", "revision=-1", "revision=1&revision=2", "revision=1&x=1"}},
		{"DatabaseMetrics_Read", "end=1900&start=1000", []string{"end=1900&start=999", "end=01900&start=1000", "end=900&start=0"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			route := Route{Name: tc.name}
			if !validBrowserAPIQuery(route, tc.valid) {
				t.Fatal("valid SDK request rejected")
			}
			for _, query := range append(tc.invalid, "", tc.valid+"&extra=1") {
				if validBrowserAPIQuery(route, query) {
					t.Errorf("unexpected selector accepted %q", query)
				}
			}
		})
	}
}

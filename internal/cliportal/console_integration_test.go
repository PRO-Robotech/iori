//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/cliportal"
	"github.com/PRO-Robotech/iori/internal/cliportal/portalroute"
	"github.com/PRO-Robotech/iori/internal/platformgateway"
)

const (
	consoleProject = "/console/projects/prj-test"
	consoleApp     = "iap-00000000000000001"
	consoleEnv     = "ien-00000000000000001"
	consoleToken   = "next_page_0123456789"
)

type consoleAuthority struct {
	revoked, mixed, blocked, expired atomic.Bool
	calls                            atomic.Int32
	entered, release                 chan struct{}
	status                           []byte
	wrongSource, denyRevisionStatus  atomic.Bool
	checkMu                          sync.Mutex
	checks                           []consolePermissionCheck
}

type consolePermissionCheck struct {
	subject, object, relation string
}

func (*consoleAuthority) Authenticate(_ context.Context, token string) (access.Actor, error) {
	if token != "test-bearer-qa" && token != "test-bearer-other" {
		return access.Actor{}, access.ErrUnauthenticated
	}
	return access.Actor{
		SubjectID: "user:" + strings.TrimPrefix(token, "test-bearer-"), ClientID: "portal",
		Level: 1, ExpiresAt: time.Now().Add(time.Minute),
	}, nil
}

func (a *consoleAuthority) Check(ctx context.Context, who access.Actor, object, relation string) (bool, error) {
	a.checkMu.Lock()
	a.checks = append(a.checks, consolePermissionCheck{who.SubjectID, object, relation})
	a.checkMu.Unlock()
	if a.revoked.Load() || who.SubjectID != "user:qa" || access.TraceIDFromContext(ctx) == "" {
		return false, nil
	}
	switch object + "#" + relation {
	case "project:prj-test#viewer",
		"iori_application:" + consoleApp + "#v_listenvironments",
		"iori_environment:" + consoleEnv + "#v_readspechistory",
		"iori_environment:" + consoleEnv + "#v_readenvironment",
		"iori_environment:" + consoleEnv + "#v_readaudit",
		"iori_environment:" + consoleEnv + "#v_readapplicationlogs",
		"iori_environment:" + consoleEnv + "#v_readbuildlogs",
		"iori_environment:" + consoleEnv + "#v_readingresslogs",
		"iori_environment:" + consoleEnv + "#v_readdatabaselogs":
		return true, nil
	case "iori_environment:" + consoleEnv + "#v_readrevisionstatus":
		return !a.denyRevisionStatus.Load(), nil
	}
	return false, nil
}

func (a *consoleAuthority) api(t *testing.T, w http.ResponseWriter, r *http.Request) {
	a.calls.Add(1)
	for name := range r.Header {
		switch name {
		case "Accept", "Authorization", "Prefer":
		default:
			t.Errorf("unexpected header %s at public read", name)
		}
	}
	if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer test-bearer-qa" {
		t.Error("unexpected recipient at public read")
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if a.blocked.CompareAndSwap(true, false) {
		close(a.entered)
		select {
		case <-a.release:
		case <-r.Context().Done():
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	const common = `"accountId":"acc-test","projectId":"prj-test","createdAt":"2026-12-20T10:00:00Z"`
	switch r.URL.RequestURI() {
	case "/iori/v1/applications?pageSize=25&projectId=prj-test":
		row := `{"name":"notes","id":"` + consoleApp + `","registration":"confirmed",` + common + `}`
		if a.mixed.Load() {
			row += "," + strings.Replace(strings.Replace(row, "acc-test", "acc-other", 1), consoleApp, "iap-00000000000000002", 1)
		}
		_, _ = io.WriteString(w, `{"applications":[`+row+`],"nextPageToken":"`+consoleToken+`"}`)
	case "/iori/v1/applications?pageSize=25&pageToken=" + consoleToken + "&projectId=prj-test":
		if a.expired.Swap(false) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"code":3,"message":"cursor diagnostic","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"iori.kacho.cloud","reason":"INVALID_CURSOR"}]}`)
			return
		}
		_, _ = io.WriteString(w, `{"applications":[{"name":"ledger","id":"iap-00000000000000002","registration":"confirmed",`+common+`}]}`)
	case "/iori/v1/environments?applicationId=" + consoleApp + "&pageSize=25":
		_, _ = io.WriteString(w, `{"environments":[{"name":"staging","id":"`+consoleEnv+`","applicationId":"`+consoleApp+`","registration":"confirmed",`+common+`}]}`)
	case "/iori/v1/environments/" + consoleEnv + "/specRevisions?pageSize=25":
		_, _ = io.WriteString(w, `{"specRevisions":[{"revision":"7","createdAt":"2026-12-21T10:00:00Z","specDigest":"sha256:`+strings.Repeat("a", 64)+`"}]}`)
	case "/iori/v1/environments/" + consoleEnv + "/status?revision=7":
		_, _ = w.Write(a.status)
	default:
		if !a.diagnosticsAPI(t, w, r) {
			t.Errorf("unexpected API request %q", r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}
}

func startConsole(t *testing.T) (*httptest.Server, *consoleAuthority) {
	t.Helper()
	edge := httptest.NewUnstartedServer(nil)
	primary := edge.Listener.Addr().String()
	handler, a := newConsoleHandler(t, "https://"+primary)
	api := httptest.NewTLSServer(handler)
	t.Cleanup(api.Close)
	edge.Config.Handler = testPortalGateway(t, primary, api, a)
	edge.StartTLS()
	t.Cleanup(edge.Close)
	return edge, a
}

func newConsoleHandler(t *testing.T, origin string) (http.Handler, *consoleAuthority) {
	t.Helper()
	a := &consoleAuthority{entered: make(chan struct{}), release: make(chan struct{})}
	local, err := platformgateway.NewPortalReadDispatcher(origin, a, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { a.api(t, w, r) }))
	if err != nil {
		t.Fatal(err)
	}
	handler, status := cliportal.NewTestConsole(t, origin, local)
	a.status = status
	return handler, a
}

type consoleBrowser struct {
	origin string
	client *http.Client
}

func newConsoleBrowser(t *testing.T, server *httptest.Server) consoleBrowser {
	t.Helper()
	return newConsoleBrowserClient(t, server.URL, server.Client().Transport)
}

func newConsoleBrowserClient(t *testing.T, origin string, transport http.RoundTripper) consoleBrowser {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return consoleBrowser{origin, &http.Client{
		Transport: transport, Jar: jar, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (b consoleBrowser) request(t *testing.T, method, path, proof string, want int, cursors ...string) string {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), method, b.origin+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Origin", b.origin)
	r.Header.Set("Authorization", "Bearer not-the-user")
	r.Header.Set("X-Iori-Subject", "user:other")
	if proof != "" {
		r.Header.Set(portalroute.ViewHeader, proof)
	}
	for _, token := range cursors {
		r.Header.Add(portalroute.CursorHeader, token)
	}
	response, err := b.client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != want || response.Header.Get("Cache-Control") != "no-store" ||
		strings.Contains(string(raw), "test-bearer") || strings.Contains(string(raw), "specDigest") {
		t.Fatalf("browser response %s %s: status %d, want %d or unsafe payload (%v)", method, r.URL.Path, response.StatusCode, want, err)
	}
	if want == http.StatusSeeOther {
		return response.Header.Get("Location")
	}
	return string(raw)
}

func (b consoleBrowser) login(t *testing.T, path, who string) {
	t.Helper()
	b.request(t, "GET", path, "", 200)
	var reply struct{ AuthorizationURL string }
	if err := json.Unmarshal([]byte(b.request(t, "POST", path, "", 200)), &reply); err != nil {
		t.Fatal(err)
	}
	target, err := url.Parse(reply.AuthorizationURL)
	if err != nil || target.Host != "kaname.test" || strings.Contains(reply.AuthorizationURL, path) {
		t.Fatal("invalid Kaname redirect")
	}
	callback := cliportal.KanameOAuthCallbackPath + "?" + url.Values{
		"state": {target.Query().Get("state")}, "code": {who + "." + target.Query().Get("challenge")},
	}.Encode()
	if got := b.request(t, "GET", callback, "", 303); got != path {
		t.Fatalf("wrong callback target %q", got)
	}
}

func (b consoleBrowser) proof(t *testing.T, path string) string {
	t.Helper()
	html := b.request(t, "GET", path, "", 200)
	match := regexp.MustCompile(`data-view="([A-Za-z0-9_-]{43})"`).FindStringSubmatch(html)
	if len(match) != 2 || strings.Contains(html, "prj-test") || strings.Contains(html, "notes") {
		t.Fatal("unsafe console page")
	}
	return match[1]
}

func TestBrowserCatalogViaGateway(t *testing.T) {
	edge, a := startConsole(t)
	b := newConsoleBrowser(t, edge)
	const read = consoleProject + "/catalog"
	const app = "/console/applications/" + consoleApp
	const env = "/console/environments/" + consoleEnv
	const status = "/environments/" + consoleEnv + "/revisions/7"
	b.request(t, "GET", read, "", 401)
	b.login(t, consoleProject, "qa")
	proof := b.proof(t, consoleProject)
	b.request(t, "GET", app+"/catalog", proof, 401)
	newConsoleBrowser(t, edge).request(t, "GET", read, proof, 401)
	b.request(t, "GET", read, proof, 400, "bad")
	b.request(t, "GET", read, proof, 400, consoleToken, consoleToken)
	if a.calls.Load() != 0 {
		t.Fatal("unbound request reached Iori")
	}
	for _, tc := range []struct {
		path, suffix, marker string
		cursors              []string
	}{
		{consoleProject, "/catalog", consoleToken, nil},
		{consoleProject, "/catalog", "ledger", []string{consoleToken}},
		{app, "/catalog", "staging", nil},
		{env, "/catalog", `"id":"7"`, nil},
		{status, "/status", "BINDING_NOT_AVAILABLE", nil},
	} {
		body := b.request(t, "GET", tc.path+tc.suffix, b.proof(t, tc.path), 200, tc.cursors...)
		if !strings.Contains(body, tc.marker) {
			t.Errorf("missing projection for %s", tc.path)
		}
	}
	a.expired.Store(true)
	if b.request(t, "GET", read, proof, 400, consoleToken) != "" {
		t.Fatal("cursor diagnostic leaked")
	}
	a.mixed.Store(true)
	b.request(t, "GET", read, proof, 503)
	a.revoked.Store(true)
	before := a.calls.Load()
	b.request(t, "GET", read, proof, 404)
	if a.calls.Load() != before {
		t.Fatal("revoked access reached API")
	}
}

func TestBrowserDropsInflightCatalogOnUserSwitch(t *testing.T) {
	edge, a := startConsole(t)
	b := newConsoleBrowser(t, edge)
	b.login(t, consoleProject, "qa")
	proof := b.proof(t, consoleProject)
	a.blocked.Store(true)
	done := make(chan error, 1)
	go func() {
		r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, edge.URL+consoleProject+"/catalog", nil)
		if err != nil {
			done <- err
			return
		}
		r.Header.Set(portalroute.ViewHeader, proof)
		res, err := b.client.Do(r)
		if err == nil {
			defer res.Body.Close()
			raw, readErr := io.ReadAll(res.Body)
			if res.StatusCode != 401 || readErr != nil || len(raw) != 0 {
				err = fmt.Errorf("stale reply was not discarded (%d)", res.StatusCode)
			}
		}
		done <- err
	}()
	select {
	case <-a.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("read did not reach Iori")
	}
	b.login(t, "/console", "other")
	close(a.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	b.request(t, "GET", consoleProject+"/catalog", proof, 401)
	b.request(t, "GET", consoleProject+"/catalog", b.proof(t, consoleProject), 404)
}

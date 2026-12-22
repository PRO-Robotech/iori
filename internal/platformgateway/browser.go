// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/acrlevel"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/cliportal"
	"github.com/PRO-Robotech/iori/internal/cliportal/portalroute"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/metricsgrant"
	workloadusage "github.com/PRO-Robotech/iori/internal/workloadusage/contract"
)

const (
	browserProfileHeader = "X-Iori-Gateway-Browser"
	browserProfileValue  = "v1"
)

// The browser has a separate origin. No upstream may supply HTML, scripts or
// cookies there. CLI, issuer and registration traffic use the normal Gateway.
type browserGateway struct {
	gateway *Gateway
	console *cliportal.Handler
	host    string
}

func (g *Gateway) withBrowser(origin, clientID string, sessions *cliportal.SessionStore, login cliportal.Backend, authority access.Authority) (*browserGateway, error) {
	host := strings.TrimPrefix(origin, "https://")
	if g == nil || g.metrics == nil || g.upstreams[Iori] == nil ||
		!cliportal.DistinctBrowserHost(origin, "https://"+g.hosts.Primary, "https://"+g.hosts.Kaname, "https://"+g.hosts.Registration, "https://"+g.hosts.Vault) ||
		!gatewayOAuthID.MatchString(clientID) || authority == nil {
		return nil, errors.New("browser requires a dedicated HTTPS origin, Kaname client and authenticated Iori upstream")
	}
	apiOrigin := "https://" + g.hosts.Primary
	policy := NewPolicy(browserAuthority{Authority: authority, clientID: clientID, audience: apiOrigin}, nil)
	dispatcher := &PortalReadDispatcher{hosts: g.hosts, policy: policy, gateway: g}
	console, err := cliportal.NewGatewayBrowser(origin, sessions, login, dispatcher, apiOrigin)
	if err != nil {
		return nil, err
	}
	return &browserGateway{gateway: g, console: console, host: host}, nil
}

func (b *browserGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Host != b.host {
		if r.Host == b.gateway.hosts.Primary && r.URL != nil {
			if page, ok := portalroute.Match(r.Method, r.URL.Path); ok {
				// Keep CLI deep links. Only navigation can cross origins.
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Referrer-Policy", "no-referrer")
				if (page.Name == portalroute.View || page.Name == portalroute.RevisionView) &&
					r.URL.RawPath == "" && r.URL.RawQuery == "" && !r.URL.ForceQuery &&
					!r.URL.IsAbs() && r.URL.Host == "" && r.URL.Opaque == "" {
					w.Header().Set("Location", "https://"+b.host+page.Page)
					w.WriteHeader(http.StatusSeeOther)
				} else {
					w.WriteHeader(http.StatusNotFound)
				}
				return
			}
		}
		b.gateway.ServeHTTP(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if r.TLS == nil || r.URL == nil || r.URL.Scheme != "" || r.URL.Host != "" || r.URL.User != nil ||
		r.URL.Opaque != "" || r.URL.RawPath != "" || r.URL.Fragment != "" || r.URL.ForceQuery ||
		len(r.Trailer) != 0 || connectionOverridesInput(r.Header, r.Header) || !emptyRequestBody(r, r.Header) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	for key := range r.Header {
		switch http.CanonicalHeaderKey(key) {
		case "Authorization", "Proxy-Authorization", "Upgrade", "X-Http-Method-Override", http.CanonicalHeaderKey(metricsgrant.Header), browserProfileHeader:
			w.WriteHeader(http.StatusBadRequest)
			return
		}
	}
	if r.URL.Path != cliportal.BrowserOAuthCallbackPath {
		page, ok := portalroute.Match(r.Method, r.URL.Path)
		if !ok || r.URL.RawQuery != "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if page.Name == portalroute.SignIn || page.Name == portalroute.RevisionSignIn {
			ip, err := envoyClientIP(r.Header)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			r = r.WithContext(r.Context())
			r.RemoteAddr = net.JoinHostPort(ip.String(), "0")
		}
		if !page.AcceptsCursor() && len(r.Header.Values(portalroute.CursorHeader)) != 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	b.console.ServeHTTP(w, r.WithContext(ctx))
}

// This private policy is only installed on the in-process SDK dispatcher.
// It has no public Bearer entry point, and checks the entire live identity.
type browserAuthority struct {
	access.Authority
	clientID, audience string
}

func (a browserAuthority) Authenticate(ctx context.Context, bearer string) (access.Actor, error) {
	read, ok := cliportal.VerifiedBrowserRead(ctx, bearer)
	identity := read.Identity
	if !ok || identity.ClientID != a.clientID || identity.Audience != a.audience {
		return access.Actor{}, access.ErrUnauthenticated
	}
	actor, err := a.Authority.Authenticate(ctx, bearer)
	if err != nil {
		return access.Actor{}, err
	}
	if actor.ClientID != identity.ClientID || actor.DirectAudience != identity.Audience ||
		actor.SubjectID != identity.SubjectID || actor.AccountID != identity.AccountID || actor.InstallationController ||
		actor.Level < 2 || actor.Level != acrlevel.Rank(identity.ACR) || !actor.ExpiresAt.Equal(read.ExpiresAt) {
		return access.Actor{}, access.ErrUnauthenticated
	}
	return actor, nil
}

// Constrain every SDK call by the actual page selected by the browser. The
// database detail pages first consult the current catalog to resolve the order.
func boundBrowserRead(route Route, r *http.Request) bool {
	bearer, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	read, verified := cliportal.VerifiedBrowserRead(r.Context(), bearer)
	if !ok || !verified || r.Method != http.MethodGet || !route.Protected || route.Backend != Iori {
		return false
	}
	return matchesBrowserView(read, route, r)
}

func matchesBrowserView(read cliportal.BrowserRead, route Route, r *http.Request) bool {
	page := read.Page
	env := environments + "/" + page.ID
	values := url.Values{}
	exact := func(path string) bool { return r.URL.Path == path && r.URL.RawQuery == values.Encode() }
	if page.Name == portalroute.Status {
		values.Set("revision", strconv.FormatInt(page.Revision, 10))
		return exact(env + "/status")
	}
	if page.Name != portalroute.Catalog {
		return false
	}
	if page.AcceptsCursor() {
		values.Set("pageSize", strconv.Itoa(portalroute.CatalogPageSize))
		if read.Cursor != "" {
			values.Set("pageToken", read.Cursor)
		}
	}
	switch page.Scope {
	case "projects":
		values.Set("projectId", page.ID)
		return exact(applications)
	case "applications":
		values.Set("applicationId", page.ID)
		return exact(environments)
	case "environments":
		return exact(env + "/specRevisions")
	case "events":
		return exact(env + "/auditEvents")
	case "resources":
		return exact(env+"/resources") && r.Header.Get("Prefer") == workloadusage.IOPreference
	case "metrics":
		return route.Name == applicationMetricsRoute && r.URL.Path == env+"/metrics" &&
			route.metrics == page.MetricsQuery(read.AsOf) && r.URL.RawQuery == r.URL.Query().Encode()
	case "application-logs", "ingress-logs", "build-logs", "database-logs":
		values.Set("limit", strconv.Itoa(ioriclient.MaxLogEvents))
		values.Set("start", strconv.FormatInt(read.AsOf.Add(-ioriclient.MaxLogWindow).Unix(), 10))
		values.Set("end", strconv.FormatInt(read.AsOf.Unix(), 10))
		if page.Scope == "database-logs" {
			values.Set("database", page.Database)
		}
		return exact(env + "/" + strings.TrimSuffix(page.Scope, "-logs") + "Logs")
	case "database-status", "database-metrics":
		if exact(env) {
			return true
		}
		if page.Database == "" {
			return false
		}
		order := env + "/databaseRequests/" + page.Database
		if page.Scope == "database-status" {
			return exact(order + "/status")
		}
		values.Set("start", strconv.FormatInt(read.AsOf.Add(-portalroute.StatisticsWindow).Unix(), 10))
		values.Set("end", strconv.FormatInt(read.AsOf.Unix(), 10))
		return exact(order + "/metrics")
	}
	return false
}

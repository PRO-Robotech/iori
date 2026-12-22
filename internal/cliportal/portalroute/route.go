// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package portalroute shares the browser allowlist between Gateway and Iori.
package portalroute

import (
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	metrics "github.com/PRO-Robotech/iori/internal/appmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
)

const (
	CatalogPageSize    = 25
	StatisticsWindow   = 15 * time.Minute
	ViewHeader         = "X-Iori-Revision-View"
	CursorHeader       = "X-Iori-Page-Token"
	ScriptPath         = "/assets/console.js"
	StylePath          = "/assets/console.css"
	RevisionScriptPath = "/assets/revision.js"

	Script         = "Console_Script"
	Style          = "Console_Style"
	RevisionScript = "RevisionPortal_Script"
	View           = "Console_View"
	SignIn         = "Console_StartSignIn"
	Catalog        = "Console_Catalog"
	RevisionView   = "RevisionPortal_View"
	RevisionSignIn = "RevisionPortal_StartSignIn"
	Status         = "RevisionPortal_Status"
)

type Route struct {
	Name     string
	Page     string
	Scope    string
	ID       string
	Revision int64
	Database string
	Metric   string
}

// MetricsQuery pins the observation to the instant the browser read was admitted.
func (r Route) MetricsQuery(now time.Time) metrics.Query {
	return metrics.Query{Metric: r.Metric, Start: now.Add(-StatisticsWindow).Unix(), End: now.Unix(), Step: 60}
}

// AcceptsCursor applies to paginated SDK reads only. Live observations
// obtain their time range and selection from the server.
func (r Route) AcceptsCursor() bool {
	if r.Name != Catalog {
		return false
	}
	switch r.Scope {
	case "projects", "applications", "environments", "events":
		return true
	}
	return false
}

const idSuffix = "[0-9a-hjkmnp-tv-z]{17}"

var (
	project     = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$")
	application = regexp.MustCompile("^iap-" + idSuffix + "$")
	environment = regexp.MustCompile("^ien-" + idSuffix + "$")
	revision    = regexp.MustCompile("^/environments/(ien-" + idSuffix + ")/revisions/([1-9][0-9]{0,18})(/status)?$")
)

// Match accepts only canonical, query-free paths on the primary HTTPS origin.
// The caller checks the authority and rejects URL escapes before matching.
func Match(method, path string) (Route, bool) {
	if method != http.MethodGet && method != http.MethodPost {
		return Route{}, false
	}
	switch path {
	case ScriptPath:
		return Route{Name: Script}, method == http.MethodGet
	case StylePath:
		return Route{Name: Style}, method == http.MethodGet
	case RevisionScriptPath:
		return Route{Name: RevisionScript}, method == http.MethodGet
	case "/console":
		return page(method, path), true
	}
	if parts := revision.FindStringSubmatch(path); parts != nil {
		number, err := strconv.ParseInt(parts[2], 10, 64)
		if err != nil {
			return Route{}, false
		}
		route := Route{Name: RevisionView, Page: strings.TrimSuffix(path, parts[3]), Scope: "revisions", ID: parts[1], Revision: number}
		if parts[3] != "" {
			route.Name = Status
			return route, method == http.MethodGet
		}
		if method == http.MethodPost {
			route.Name = RevisionSignIn
		}
		return route, true
	}
	resource, ok := strings.CutPrefix(path, "/console/")
	if !ok {
		return Route{}, false
	}
	scope, rest, _ := strings.Cut(resource, "/")
	// The first segment after the scope is always an ID. A project may
	// itself be called "catalog".
	rest, read := strings.CutSuffix(rest, "/catalog")
	id, detail, hasDetail := strings.Cut(rest, "/")
	route := page(method, "/console/"+scope+"/"+rest)
	route.Scope, route.ID = scope, id
	switch {
	case scope == "projects" && project.MatchString(id) && !hasDetail,
		scope == "applications" && application.MatchString(id) && !hasDetail:
	case scope == "environments" && environment.MatchString(id):
		if hasDetail && !route.environmentDetail(detail) {
			return Route{}, false
		}
	default:
		return Route{}, false
	}
	if read {
		if method != http.MethodGet {
			return Route{}, false
		}
		route.Name = Catalog
	}
	return route, true
}

func (r *Route) environmentDetail(detail string) bool {
	switch detail {
	case "resources", "events":
		r.Scope = detail
	case "logs/application", "logs/build", "logs/ingress":
		r.Scope = strings.TrimPrefix(detail, "logs/") + "-logs"
	case "metrics/" + metrics.RequestRate, "metrics/" + metrics.HTTP5xxRate:
		r.Scope, r.Metric = "metrics", strings.TrimPrefix(detail, "metrics/")
	case "databases":
		r.Scope = "database-status"
	default:
		order, ok := strings.CutPrefix(detail, "databases/")
		if !ok {
			return false
		}
		name, action, _ := strings.Cut(order, "/")
		if !databaseidentity.ValidRequestID(name) {
			return false
		}
		switch action {
		case "status", "logs", "metrics":
			r.Scope, r.Database = "database-"+action, name
		default:
			return false
		}
	}
	return true
}

func page(method, path string) Route {
	if method == http.MethodPost {
		return Route{Name: SignIn, Page: path}
	}
	return Route{Name: View, Page: path}
}

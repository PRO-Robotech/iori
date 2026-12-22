// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package portalroute shares the browser allowlist between Gateway and Iori.
package portalroute

import (
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

const (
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
	raw, read := strings.CutSuffix(resource, "/catalog")
	scope, id, _ := strings.Cut(raw, "/")
	switch {
	case scope == "projects" && project.MatchString(id),
		scope == "applications" && application.MatchString(id),
		scope == "environments" && environment.MatchString(id):
		route := page(method, "/console/"+raw)
		route.Scope, route.ID = scope, id
		if read {
			route.Name = Catalog
			return route, method == http.MethodGet
		}
		return route, true
	}
	return Route{}, false
}

func page(method, path string) Route {
	if method == http.MethodPost {
		return Route{Name: SignIn, Page: path}
	}
	return Route{Name: View, Page: path}
}

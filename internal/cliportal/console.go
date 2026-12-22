// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"context"
	_ "embed"
	"errors"
	"html/template"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/cliportal/portalroute"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

//go:embed console.html
var consoleHTML string

//go:embed console.css
var consoleStyle string

//go:embed console.js
var consoleScript string

//go:embed diagnostics.js
var diagnosticsScript string

var consolePage = template.Must(template.New("console").Parse(consoleHTML))

func browserTitle(route portalroute.Route) string {
	switch route.Scope {
	case "projects":
		return "Приложения"
	case "applications":
		return "Окружения"
	case "environments":
		return "История ревизий"
	case "revisions":
		return "Статус ревизии"
	case "events":
		return "События"
	case "resources":
		return "Ресурсы"
	case "metrics":
		return "HTTP-трафик"
	case "database-status":
		if route.Database == "" {
			return "Базы данных"
		}
		return "Состояние PostgreSQL"
	case "database-metrics":
		return "Метрики PostgreSQL"
	case "database-logs":
		return "Журнал PostgreSQL"
	case "application-logs":
		return "Журнал приложения"
	case "build-logs":
		return "Журнал сборки"
	case "ingress-logs":
		return "Входящие запросы"
	default:
		return "Консоль приложений"
	}
}

// The browser receives a projection, never the raw spec, digest or operation data.
type catalogRow struct {
	ID        string `json:"id"`
	Name      string `json:"name,omitempty"`
	CreatedAt string `json:"createdAt"`
}

type catalogView struct {
	AccountID string       `json:"accountId,omitempty"`
	ProjectID string       `json:"projectId,omitempty"`
	Items     []catalogRow `json:"items"`
	Next      string       `json:"next,omitempty"`
}

var errCatalogScope = errors.New("catalog does not match the requested scope")

func (h *Handler) catalog(ctx context.Context, route portalroute.Route, token string) (catalogView, ioriclient.ResponseMeta, error) {
	size := int32(portalroute.CatalogPageSize)
	page := ioriclient.CatalogPage{Size: &size}
	if token != "" {
		page.Token = &token
	}
	view := catalogView{Items: []catalogRow{}}
	var meta ioriclient.ResponseMeta
	switch route.Scope {
	case "projects":
		list, info, err := h.revisions.ListApplications(ctx, route.ID, page)
		if err != nil {
			return catalogView{}, info, err
		}
		meta, view.Next = info, list.GetNextPageToken()
		for _, app := range list.GetApplications() {
			if !view.bind(app.GetAccountId(), app.GetProjectId()) {
				return catalogView{}, meta, errCatalogScope
			}
			view.Items = append(view.Items, catalogRow{ID: app.GetId(), Name: app.GetName(),
				CreatedAt: app.GetCreatedAt().AsTime().Format(time.RFC3339Nano)})
		}
	case "applications":
		list, info, err := h.revisions.ListEnvironments(ctx, route.ID, page)
		if err != nil {
			return catalogView{}, info, err
		}
		meta, view.Next = info, list.GetNextPageToken()
		for _, env := range list.GetEnvironments() {
			if !view.bind(env.GetAccountId(), env.GetProjectId()) {
				return catalogView{}, meta, errCatalogScope
			}
			view.Items = append(view.Items, catalogRow{ID: env.GetId(), Name: env.GetName(),
				CreatedAt: env.GetCreatedAt().AsTime().Format(time.RFC3339Nano)})
		}
	case "environments":
		list, info, err := h.revisions.ListSpecRevisions(ctx, route.ID, size, token)
		if err != nil {
			return catalogView{}, info, err
		}
		meta, view.Next = info, list.GetNextPageToken()
		for _, entry := range list.GetSpecRevisions() {
			view.Items = append(view.Items, catalogRow{ID: strconv.FormatInt(entry.GetRevision(), 10),
				CreatedAt: entry.GetCreatedAt().AsTime().Format(time.RFC3339Nano)})
		}
	default:
		return catalogView{}, meta, errCatalogScope
	}
	if len(view.Items) > int(size) || token != "" && token == view.Next {
		return catalogView{}, meta, errCatalogScope
	}
	return view, meta, nil
}

// The SDK checks the requested parent ID on each row. A page must also
// describe one canonical project and account, even for an application deep link.
func (v *catalogView) bind(account, project string) bool {
	if len(v.Items) == 0 {
		v.AccountID, v.ProjectID = account, project
	}
	return v.AccountID == account && v.ProjectID == project
}

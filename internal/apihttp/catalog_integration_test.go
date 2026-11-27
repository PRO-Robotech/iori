// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp_test

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	catalogAccount  = "acc-00000000000000021"
	catalogProject  = "prj-00000000000000021"
	emptyProject    = "prj-00000000000000022"
	catalogApp      = "iap-00000000000000021"
	hiddenCatalog   = "iap-00000000000000022"
	lastCatalog     = "iap-00000000000000023"
	draftCatalog    = "iap-00000000000000024"
	catalogStaging  = "ien-00000000000000021"
	catalogProd     = "ien-00000000000000022"
	catalogPreview  = "ien-00000000000000023"
	catalogOwner    = "catalog-owner"
	catalogOther    = "catalog-support"
	catalogClient   = "catalog-client"
	otherClient     = "catalog-other-client"
	catalogAppsPath = "/iori/v1/applications"
	catalogEnvsPath = "/iori/v1/environments"
)

type catalogAuthorities struct {
	*testAuthorities
	deny            atomic.Value
	unavailable     atomic.Value
	withdrawn       atomic.Value
	denyViewer      atomic.Bool
	denyEnvironment atomic.Bool
}

func (a *catalogAuthorities) Authenticate(_ context.Context, bearer string) (access.Actor, error) {
	if bearer != catalogOwner && bearer != catalogOther && bearer != otherClient {
		return access.Actor{}, access.ErrUnauthenticated
	}
	subject, client := "user:"+catalogOwner, catalogClient
	if bearer == catalogOther {
		subject = "user:" + catalogOther
	}
	if bearer == otherClient {
		client = otherClient
	}
	return access.Actor{SubjectID: subject, ClientID: client, Level: 1, ExpiresAt: time.Now().Add(time.Minute)}, nil
}

func (a *catalogAuthorities) Check(_ context.Context, actor access.Actor, object, relation string) (bool, error) {
	if object == a.unavailable.Load() {
		return false, access.ErrUnavailable
	}
	if object == a.deny.Load() {
		return false, nil
	}
	switch object {
	case "project:" + catalogProject, "project:" + emptyProject:
		return relation == "viewer" && !a.denyViewer.Load() || relation == "editor" || relation == "admin" && actor.SubjectID == "user:"+catalogOther, nil
	case "iori_application:" + catalogApp:
		return relation == "v_readapplication" || relation == "v_listenvironments" && !a.denyEnvironment.Load() || relation == "v_readdraft" || relation == "v_supportdraft", nil
	case "iori_application:" + lastCatalog:
		return relation == "v_readapplication", nil
	case "iori_environment:" + catalogStaging, "iori_environment:" + catalogProd:
		return relation == "v_readenvironment", nil
	default:
		return false, nil
	}
}

func (a *catalogAuthorities) ResolveProject(_ context.Context, id string) (service.ProjectReference, bool, error) {
	if id != catalogProject && id != emptyProject {
		return service.ProjectReference{}, false, nil
	}
	return service.ProjectReference{AccountID: catalogAccount, ProjectID: id}, true, nil
}

func (a *catalogAuthorities) ApplicationConfirmed(_ context.Context, address store.Address) (bool, error) {
	return address.AccountID == catalogAccount && address.ProjectID == catalogProject && address.EnvironmentID == "" &&
		address.ApplicationID != a.withdrawn.Load(), nil
}

func (a *catalogAuthorities) Confirmed(_ context.Context, address store.Address) (bool, error) {
	return address.AccountID == catalogAccount && address.ProjectID == catalogProject && address.ApplicationID == catalogApp &&
		address.EnvironmentID != a.withdrawn.Load(), nil
}

func TestW2Catalog(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("run scripts/test-dl01.sh '^TestW2Catalog$' to start the isolated PostgreSQL fixture")
	}
	ctx := t.Context()
	admin := testPool(t, socket, "iori_dl01_admin")
	var isolated bool
	if err := admin.QueryRow(ctx, `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL fixture required: %v", err)
	}
	if err := store.Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	mustExec(t, admin, `CREATE ROLE iori_catalog_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION`)
	mustExec(t, admin, `GRANT iori_runtime TO iori_catalog_runtime`)
	mustExec(t, admin, `INSERT INTO iori.applications
		(account_id, project_id, application_id, name, confirmed, created_at, creator_id, creator_kind, creator_client_id)
		VALUES ($1,$2,$3,'zebra',true,'2026-01-01T15:04:05Z',NULL,NULL,NULL),
			($1,$2,$4,'beta',true,'2026-01-01T15:04:05Z',NULL,NULL,NULL),
			($1,$2,$5,'alpha',true,'2026-01-01T15:04:05Z',NULL,NULL,NULL),
			($1,$2,$6,'draft-app',false,'2026-01-01T15:04:05Z',$7,'user',$8)`,
		catalogAccount, catalogProject, catalogApp, hiddenCatalog, lastCatalog, draftCatalog, "user:"+catalogOwner, catalogClient)
	mustExec(t, admin, `INSERT INTO iori.environments
		(account_id, project_id, application_id, environment_id, name, confirmed, creator_id, creator_kind, creator_client_id)
		VALUES ($1,$2,$3,$4,'staging',true,NULL,NULL,NULL), ($1,$2,$3,$5,'production',true,NULL,NULL,NULL),
			($1,$2,$3,$6,'preview',false,$7,'user',$8)`,
		catalogAccount, catalogProject, catalogApp, catalogStaging, catalogProd, catalogPreview, "user:"+catalogOwner, catalogClient)
	base := new(testAuthorities)
	authorities := &catalogAuthorities{testAuthorities: base}
	repo, err := store.New(testPool(t, socket, "iori_catalog_runtime"), base)
	if err != nil {
		t.Fatal(err)
	}
	preconditions, err := service.NewPreconditionKeys("pre", map[string][]byte{"pre": bytes.Repeat([]byte{1}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := service.New(repo, authorities, authorities, testManifest{base}, preconditions,
		service.SpecRules{CurrentVersion: spec.Version1, Normalize: spec.NormalizeDL01})
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithReservations(repo, authorities)
	if err != nil {
		t.Fatal(err)
	}
	configure := func(active string) func(context.Context, string, string, string, string, string) httpResult {
		t.Helper()
		keys, err := service.NewCursorKeys(active, map[string][]byte{"cursor": bytes.Repeat([]byte{2}, 32)})
		if err != nil {
			t.Fatal(err)
		}
		withCatalog, err := svc.WithCatalog(repo, keys)
		if err != nil {
			t.Fatal(err)
		}
		return serveHTTP(t, withCatalog, authorities)
	}
	request := configure("cursor")
	get := func(path, bearer string) httpResult { return request(ctx, http.MethodGet, path, "", "", bearer) }
	apps := catalogAppsPath + "?projectId=" + catalogProject
	envs := catalogEnvsPath + "?applicationId=" + catalogApp
	var pageToken string
	t.Run("V03_page_is_authorized_and_ordered", func(t *testing.T) {
		page := new(ioriv1.ListApplicationsResponse)
		get(apps+"&pageSize=1", catalogOwner).decode(t, page)
		pageToken = page.GetNextPageToken()
		if len(page.GetApplications()) != 1 || page.GetApplications()[0].GetId() != catalogApp || pageToken == "" {
			t.Fatalf("expected the first canonical ID and a visible continuation: %v", page)
		}
		get(apps+"&pageSize=1&pageToken="+url.QueryEscape(pageToken), catalogOwner).decode(t, page)
		if len(page.GetApplications()) != 1 || page.GetApplications()[0].GetId() != lastCatalog || page.NextPageToken != nil {
			t.Fatalf("expected the other readable application and no continuation: %v", page)
		}
		authorities.deny.Store("iori_application:" + lastCatalog)
		defer func() { authorities.deny.Store("") }()
		get(apps+"&pageSize=1", catalogOwner).decode(t, page)
		if len(page.GetApplications()) != 1 || page.NextPageToken != nil {
			t.Fatalf("a hidden tail changed the page: %v", page)
		}
		get(apps+"&pageToken="+url.QueryEscape(pageToken), catalogOwner).decode(t, page)
		if len(page.GetApplications()) != 0 || page.NextPageToken != nil {
			t.Fatalf("a previous cursor retained revoked access: %v", page)
		}
	})
	t.Run("V03_invalid_cursor_and_unavailable_scan", func(t *testing.T) {
		if pageToken == "" {
			t.Fatal("control page did not produce a cursor")
		}
		suffix := "&pageToken=" + url.QueryEscape(pageToken)
		get(catalogAppsPath+"?projectId="+emptyProject+suffix, catalogOwner).fail(t, 400, codes.InvalidArgument, "INVALID_CURSOR")
		get(apps+suffix+"&filter="+url.QueryEscape(`name="unknown"`), catalogOwner).fail(t, 400, codes.InvalidArgument, "INVALID_CURSOR")
		get(apps+suffix, catalogOther).fail(t, 400, codes.InvalidArgument, "INVALID_CURSOR")
		get(apps+suffix, otherClient).fail(t, 400, codes.InvalidArgument, "INVALID_CURSOR")
		get(envs+suffix, catalogOwner).fail(t, 400, codes.InvalidArgument, "INVALID_CURSOR")
		get(apps+suffix+"x", catalogOwner).fail(t, 400, codes.InvalidArgument, "INVALID_CURSOR")
		get(apps+"&pageSize=101", catalogOwner).fail(t, 400, codes.InvalidArgument, "BAD_REQUEST")
		get(apps+"&filter="+url.QueryEscape(`name CONTAINS "a"`), catalogOwner).fail(t, 400, codes.InvalidArgument, "BAD_REQUEST")
		authorities.unavailable.Store("iori_application:" + lastCatalog)
		get(apps+"&pageSize=1", catalogOwner).fail(t, 503, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
		authorities.unavailable.Store("")
		withoutIssuance := configure("")
		withoutIssuance(ctx, http.MethodGet, apps+"&pageSize=1", "", "", catalogOwner).fail(t, 503, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
		withoutIssuance(ctx, http.MethodGet, apps+suffix, "", "", catalogOwner).decode(t, new(ioriv1.ListApplicationsResponse))
	})
	t.Run("V05_exact_draft_and_live_application", func(t *testing.T) {
		app := new(ioriv1.Application)
		get(catalogAppsPath+"/"+draftCatalog, catalogOwner).decode(t, app)
		if app.GetId() != draftCatalog || app.GetRegistration() != "pending" {
			t.Fatalf("expected pending draft metadata: %v", app)
		}
		get(catalogAppsPath+"/"+draftCatalog, catalogOther).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
		page := new(ioriv1.ListApplicationsResponse)
		get(apps+"&filter="+url.QueryEscape(`name="draft-app"`), catalogOwner).decode(t, page)
		if len(page.GetApplications()) != 1 || page.GetApplications()[0].GetId() != draftCatalog || page.NextPageToken != nil {
			t.Fatalf("expected the exact draft: %v", page)
		}
		result := get(apps+"&filter="+url.QueryEscape(`name="draft-app"`), catalogOther)
		result.decode(t, page)
		if len(page.GetApplications()) != 0 || page.NextPageToken != nil || !strings.Contains(string(result.body), `"applications":[]`) {
			t.Fatalf("expected an empty array for inaccessible draft: %s", result.body)
		}
		authorities.denyViewer.Store(true)
		get(apps, catalogOwner).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
		get(catalogAppsPath+"/"+catalogApp, catalogOwner).decode(t, app)
		authorities.denyViewer.Store(false)
		authorities.withdrawn.Store(catalogApp)
		get(catalogAppsPath+"/"+catalogApp, catalogOwner).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
		authorities.withdrawn.Store("")
	})
	t.Run("V07_environment_rights_and_draft", func(t *testing.T) {
		page := new(ioriv1.ListEnvironmentsResponse)
		get(envs, catalogOwner).decode(t, page)
		if len(page.GetEnvironments()) != 2 {
			t.Fatalf("expected two visible confirmed environments: %v", page)
		}
		authorities.withdrawn.Store(catalogProd)
		get(envs, catalogOwner).decode(t, page)
		if len(page.GetEnvironments()) != 1 || page.GetEnvironments()[0].GetId() != catalogStaging {
			t.Fatalf("withdrawn registration was disclosed: %v", page)
		}
		authorities.withdrawn.Store("")
		authorities.deny.Store("iori_environment:" + catalogProd)
		get(envs, catalogOwner).decode(t, page)
		if len(page.GetEnvironments()) != 1 || page.GetEnvironments()[0].GetId() != catalogStaging {
			t.Fatalf("record without read permission was disclosed: %v", page)
		}
		authorities.deny.Store("")
		authorities.denyEnvironment.Store(true)
		get(envs, catalogOwner).fail(t, 403, codes.PermissionDenied, "FORBIDDEN_ACTION")
		authorities.denyEnvironment.Store(false)
		get(envs+"&filter="+url.QueryEscape(`name="preview"`), catalogOwner).decode(t, page)
		if len(page.GetEnvironments()) != 1 || page.GetEnvironments()[0].GetId() != catalogPreview ||
			page.GetEnvironments()[0].GetRegistration() != "pending" || page.NextPageToken != nil {
			t.Fatalf("expected exact draft environment metadata: %v", page)
		}
		get(envs+"&filter="+url.QueryEscape(`name="preview"`), catalogOther).decode(t, page)
		if len(page.GetEnvironments()) != 0 || page.NextPageToken != nil {
			t.Fatalf("support access without a case disclosed a draft: %v", page)
		}
		path := catalogEnvsPath + "/" + catalogPreview
		view := new(ioriv1.EnvironmentView)
		get(path, catalogOwner).decode(t, view)
		if view.GetEnvironment().GetId() != catalogPreview || view.GetEnvironment().GetRegistration() != "pending" ||
			view.Current != nil || view.SpecState != nil || view.WritePrecondition != nil {
			t.Fatalf("draft Environment.Get must only return metadata: %v", view)
		}
		get(path, catalogOther).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
		authorities.withdrawn.Store(catalogApp)
		defer authorities.withdrawn.Store("")
		get(path, catalogOwner).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
	})
}

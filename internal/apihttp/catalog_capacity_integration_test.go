// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp_test

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"google.golang.org/grpc/codes"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type capacityCatalogAuthority struct {
	*catalogAuthorities
	stride            atomic.Int32
	failAt            atomic.Int32
	holdAt            atomic.Int32
	rejectBeyondPage  atomic.Bool
	observedRejection chan struct{}
	checks            atomic.Int32
	active            atomic.Int32
	peak              atomic.Int32
}

func (a *capacityCatalogAuthority) Check(ctx context.Context, actor access.Actor, object, relation string) (bool, error) {
	id, isApplication := strings.CutPrefix(object, "iori_application:iap-")
	if !isApplication || relation != "v_readapplication" {
		return a.catalogAuthorities.Check(ctx, actor, object, relation)
	}
	position, err := strconv.ParseInt(id, 10, 32)
	if err != nil {
		return false, access.ErrUnavailable
	}
	a.checks.Add(1)
	active := a.active.Add(1)
	defer a.active.Add(-1)
	for peak := a.peak.Load(); active > peak; peak = a.peak.Load() {
		if a.peak.CompareAndSwap(peak, active) {
			break
		}
	}
	if int32(position) == a.holdAt.Load() {
		<-ctx.Done()
		return false, access.ErrUnavailable
	}
	if a.rejectBeyondPage.Load() {
		switch position {
		case 102:
			close(a.observedRejection)
			return false, access.ErrUnauthenticated
		case 101:
			select {
			case <-a.observedRejection:
			case <-ctx.Done():
				return false, access.ErrUnavailable
			}
		}
	}
	// Model independent IAM RTT on the exact read paths. PostgreSQL, TLS and
	// the catalog handler are live in this fixture.
	select {
	case <-time.After(8 * time.Millisecond):
	case <-ctx.Done():
		return false, access.ErrUnavailable
	}
	if int32(position) == a.failAt.Load() {
		return false, access.ErrUnavailable
	}
	return int32(position)%a.stride.Load() == 0, nil
}

func TestO07CatalogCapacity(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("run scripts/test-dl01.sh '^TestO07CatalogCapacity$' to start PostgreSQL")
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
	mustExec(t, admin, `CREATE ROLE iori_capacity_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION`)
	mustExec(t, admin, `GRANT iori_runtime TO iori_capacity_runtime`)
	mustExec(t, admin, `INSERT INTO iori.applications
		(account_id, project_id, application_id, name, confirmed, created_at)
		SELECT $1, $2, 'iap-' || lpad(n::text, 17, '0'), 'app-' || n::text, true,
			'2026-01-01T15:04:05Z'::timestamptz + ((n-1)/10) * interval '1 second'
		FROM generate_series(1, 500) AS n ORDER BY n DESC`, catalogAccount, catalogProject)
	base := new(testAuthorities)
	authority := &capacityCatalogAuthority{
		catalogAuthorities: &catalogAuthorities{testAuthorities: base},
		observedRejection:  make(chan struct{}),
	}
	repo, err := store.New(testPool(t, socket, "iori_capacity_runtime"), base)
	if err != nil {
		t.Fatal(err)
	}
	preconditions, err := service.NewPreconditionKeys("pre", map[string][]byte{"pre": bytes.Repeat([]byte{1}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := service.New(repo, authority, authority, testManifest{base}, preconditions,
		service.SpecRules{CurrentVersion: spec.Version1, Normalize: spec.NormalizeDL01})
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithReservations(repo, authority)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := service.NewCursorKeys("cursor", map[string][]byte{"cursor": bytes.Repeat([]byte{2}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithCatalog(repo, keys)
	if err != nil {
		t.Fatal(err)
	}
	request := serveHTTP(t, svc, authority)
	path := catalogAppsPath + "?projectId=" + catalogProject + "&pageSize=100"
	for _, tc := range []struct {
		name               string
		stride, fail, hold int32
		count              int
		more               bool
		wantCode           codes.Code
		reject             bool
	}{
		{name: "all applications", stride: 1, count: 100, more: true},
		{name: "sparse application permissions", stride: 20, count: 25},
		{name: "unavailable decision in required tail", stride: 20, fail: 500, wantCode: codes.Unavailable},
		{name: "unavailable decision beyond known page", stride: 1, fail: 102, count: 100, more: true},
		{name: "slow decision beyond known page", stride: 1, hold: 102, count: 100, more: true},
		{name: "credential rejected beyond known page", stride: 1, reject: true, wantCode: codes.Unauthenticated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			authority.stride.Store(tc.stride)
			authority.failAt.Store(tc.fail)
			authority.holdAt.Store(tc.hold)
			authority.checks.Store(0)
			authority.peak.Store(0)
			authority.rejectBeyondPage.Store(tc.reject)
			start := time.Now()
			result := request(t.Context(), http.MethodGet, path, "", "", catalogOwner)
			t.Logf("HTTP %d, elapsed %s, candidate decisions %d, peak concurrent %d", result.status,
				time.Since(start), authority.checks.Load(), authority.peak.Load())
			if tc.stride == 20 && authority.checks.Load() != 500 {
				t.Errorf("sparse page required 500 decisions, got %d", authority.checks.Load())
			}
			if peak, active := authority.peak.Load(), authority.active.Load(); peak < 2 || peak > store.CatalogBatchSize || active != 0 {
				t.Fatalf("expected bounded and joined permission checks, got peak %d and %d active", peak, active)
			}
			switch tc.wantCode {
			case codes.Unauthenticated:
				result.fail(t, http.StatusUnauthorized, codes.Unauthenticated, "AUTHN_REQUIRED")
			case codes.Unavailable:
				result.fail(t, http.StatusServiceUnavailable, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
			}
			if tc.wantCode != codes.OK {
				if bytes.Contains(result.body, []byte(`"applications"`)) || bytes.Contains(result.body, []byte(`"nextPageToken"`)) {
					t.Fatalf("failure returned a partial page: %s", result.body)
				}
				return
			}
			page := new(ioriv1.ListApplicationsResponse)
			result.decode(t, page)
			if len(page.GetApplications()) != tc.count || (page.GetNextPageToken() != "") != tc.more {
				t.Fatalf("unexpected page size %d or continuation", len(page.GetApplications()))
			}
			for index, application := range page.GetApplications() {
				want := fmt.Sprintf("iap-%017d", (index+1)*int(tc.stride))
				if application.GetId() != want {
					t.Fatalf("application %d = %q, want %q", index, application.GetId(), want)
				}
			}
		})
	}
	t.Run("database rejects application 501", func(t *testing.T) {
		_, err := admin.Exec(t.Context(), `INSERT INTO iori.applications
			(account_id, project_id, application_id, name, confirmed, created_at)
			VALUES ($1,$2,'iap-00000000000000501','app-501',true,'2026-01-01T15:10:00Z')`, catalogAccount, catalogProject)
		if databaseError, ok := err.(*pgconn.PgError); !ok || databaseError.Code != "23514" || databaseError.Message != "application limit exceeded" {
			t.Fatalf("expected the application quota to reject the insert, got %v", err)
		}
	})
}

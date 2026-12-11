// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	wireCatalogSize     = 500
	wireCatalogTailSize = (wireCatalogSize-1)%store.CatalogBatchSize + 1
	wireCatalogHopDelay = 8 * time.Millisecond
	wireCatalogIssuer   = "https://catalog-issuer.test"
	wireCatalogAudience = "catalog-iori"
	wireCatalogJTI      = "catalog-session"
)

type wireCatalogAttempt struct {
	stride, unavailable int
	revokeOnTail        bool
	introspections      atomic.Int32
	jtiChecks           atomic.Int32
	viewerChecks        atomic.Int32
	visibilityChecks    atomic.Int32
	projectReads        atomic.Int32
	registrations       atomic.Int32
	candidateChecks     [wireCatalogSize]atomic.Int32
	tailSiblingsChecked chan struct{}
	revoked             atomic.Bool
	revokedChecks       atomic.Int32
}

type wireCatalogOwners struct {
	*catalogAuthorities
	attempt     *atomic.Pointer[wireCatalogAttempt]
	revocations *pgxpool.Pool
}

func (o wireCatalogOwners) ResolveProject(ctx context.Context, id string) (service.ProjectReference, bool, error) {
	o.attempt.Load().projectReads.Add(1)
	return o.catalogAuthorities.ResolveProject(ctx, id)
}

func (o wireCatalogOwners) ApplicationConfirmed(ctx context.Context, address store.Address) (bool, error) {
	confirmed, err := o.catalogAuthorities.ApplicationConfirmed(ctx, address)
	a := o.attempt.Load()
	a.registrations.Add(1)
	if confirmed && a.revokeOnTail && address.ApplicationID == wireCatalogAppID(wireCatalogSize) {
		// Recording the JTI revocation after the last required row decision
		// isolates the final credential check from checks during the scan.
		if _, err := o.revocations.Exec(ctx, `INSERT INTO catalog_wire_revocations (jti) VALUES ($1)`, wireCatalogJTI); err != nil {
			return false, err
		}
		a.revoked.Store(true)
	}
	return confirmed, err
}

type wireCatalogIAM struct {
	iamv1.UnimplementedInternalIAMServiceServer
	iamv1.UnimplementedInternalSessionRevocationsServiceServer
	attempt *atomic.Pointer[wireCatalogAttempt]
}

func (s wireCatalogIAM) Check(ctx context.Context, question *iamv1.CheckRequest) (*iamv1.CheckResponse, error) {
	if question.GetSubjectId() != "user:"+catalogOwner || question.GetConsistency() != iamv1.CheckRequest_HIGHER_CONSISTENCY {
		return nil, status.Error(codes.InvalidArgument, "unexpected catalog permission question")
	}
	a := s.attempt.Load()
	if question.GetObject() == "project:"+catalogProject {
		switch question.GetRelation() {
		case "viewer":
			a.viewerChecks.Add(1)
			return &iamv1.CheckResponse{Allowed: true}, waitWireCatalogHop(ctx)
		case "v_get":
			a.visibilityChecks.Add(1)
			return &iamv1.CheckResponse{Allowed: true}, waitWireCatalogHop(ctx)
		}
	}
	id, ok := strings.CutPrefix(question.GetObject(), "iori_application:iap-")
	number, err := strconv.Atoi(id)
	if !ok || err != nil || number < 1 || number > wireCatalogSize || question.GetRelation() != "v_readapplication" {
		return nil, status.Error(codes.InvalidArgument, "unexpected application permission question")
	}
	position := wireCatalogReverseGroups(number)
	a.candidateChecks[position-1].Add(1)
	if err := waitWireCatalogHop(ctx); err != nil {
		return nil, err
	}
	if position == a.unavailable {
		return nil, status.Error(codes.Unavailable, "required catalog decision unavailable")
	}
	if a.revokeOnTail && position > wireCatalogSize-wireCatalogTailSize {
		if position == wireCatalogSize {
			for range wireCatalogTailSize - 1 {
				select {
				case <-a.tailSiblingsChecked:
				case <-ctx.Done():
					return nil, status.FromContextError(ctx.Err()).Err()
				}
			}
		} else {
			a.tailSiblingsChecked <- struct{}{}
		}
	}
	return &iamv1.CheckResponse{Allowed: position%a.stride == 0}, nil
}

func (s wireCatalogIAM) IsRevoked(ctx context.Context, question *iamv1.IsRevokedRequest) (*iamv1.IsRevokedResponse, error) {
	if question.GetTokenJti() != wireCatalogJTI {
		return nil, status.Error(codes.InvalidArgument, "unexpected catalog JTI")
	}
	a := s.attempt.Load()
	a.jtiChecks.Add(1)
	if err := waitWireCatalogHop(ctx); err != nil {
		return nil, err
	}
	revoked := a.revoked.Load()
	if revoked {
		a.revokedChecks.Add(1)
	}
	return &iamv1.IsRevokedResponse{Revoked: revoked}, nil
}

func waitWireCatalogHop(ctx context.Context) error {
	timer := time.NewTimer(wireCatalogHopDelay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return status.FromContextError(ctx.Err()).Err()
	}
}

// Reverse groups of ten IDs while retaining the order within each group.
// The expected keyset order must use the timestamp and the ID tie-breaker.
func wireCatalogReverseGroups(value int) int {
	return (wireCatalogSize-value)/10*10 + (value-1)%10 + 1
}

func wireCatalogAppID(position int) string {
	return fmt.Sprintf("iap-%017d", wireCatalogReverseGroups(position))
}

func TestO07CatalogWireCapacity(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("run scripts/test-dl01.sh '^TestO07CatalogWireCapacity$' to start the isolated PostgreSQL fixture")
	}
	const database = "iori_catalog_wire_capacity_test"
	admin := newTestDatabase(t, socket, database)
	mustExec(t, admin, `CREATE ROLE iori_catalog_wire_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION`)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := admin.Exec(ctx, `DROP ROLE iori_catalog_wire_runtime`); err != nil {
			t.Errorf("drop the catalog wire fixture role: %v", err)
		}
	})
	mustExec(t, admin, `GRANT iori_runtime TO iori_catalog_wire_runtime`)
	mustExec(t, admin, `CREATE TABLE catalog_wire_revocations (jti text PRIMARY KEY)`)
	mustExec(t, admin, `INSERT INTO iori.applications (account_id, project_id, application_id, name, confirmed, created_at)
		SELECT $1, $2, 'iap-' || lpad(((($3-n)/10)*10 + (n-1)%10 + 1)::text, 17, '0'),
			'app-' || n::text, true, '2026-01-01T15:04:05Z'::timestamptz + ((n-1)/10) * interval '1 second'
		FROM generate_series(1, $3::int) AS n ORDER BY n DESC`, catalogAccount, catalogProject, wireCatalogSize)

	var attempt atomic.Pointer[wireCatalogAttempt]
	authority, token := newWireCatalogKaname(t, &attempt)
	base := new(testAuthorities)
	owners := wireCatalogOwners{catalogAuthorities: &catalogAuthorities{testAuthorities: base}, attempt: &attempt, revocations: admin}
	pool := testPoolInDB(t, socket, "iori_catalog_wire_runtime", database)
	repo, err := store.New(pool, base)
	if err != nil {
		t.Fatal(err)
	}
	preconditions, err := service.NewPreconditionKeys("pre", map[string][]byte{"pre": bytes.Repeat([]byte{1}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := service.New(repo, authority, owners, testManifest{base}, preconditions,
		service.SpecRules{CurrentVersion: spec.Version1, Normalize: spec.NormalizeDL01})
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithReservations(repo, owners)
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
	svc, err = svc.WithRequestQuota(func(ctx context.Context, subject string, address store.Address, mutation bool) (time.Duration, error) {
		return repo.SpendRequestQuota(ctx, subject, address, mutation, false)
	})
	if err != nil {
		t.Fatal(err)
	}
	request := serveHTTP(t, svc, authority)
	path := catalogAppsPath + "?projectId=" + catalogProject + "&pageSize=100"
	for _, tc := range []struct {
		name                   string
		stride, unavailable    int
		revokeOnTail           bool
		count, registrationMin int
		more                   bool
		wantStatus             int
		wantCode               codes.Code
		wantReason             string
	}{
		{name: "full", stride: 1, count: 100, registrationMin: 101, more: true, wantStatus: http.StatusOK},
		{name: "sparse", stride: 20, count: 25, registrationMin: 25, wantStatus: http.StatusOK},
		{name: "required_tail_unavailable", stride: 20, unavailable: wireCatalogSize, registrationMin: 24,
			wantStatus: http.StatusServiceUnavailable, wantCode: codes.Unavailable, wantReason: "DEPENDENCY_UNAVAILABLE"},
		{name: "session_revoked_after_final_permission", stride: 20, revokeOnTail: true, registrationMin: 25,
			wantStatus: http.StatusUnauthorized, wantCode: codes.Unauthenticated, wantReason: "AUTHN_REQUIRED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &wireCatalogAttempt{stride: tc.stride, unavailable: tc.unavailable, revokeOnTail: tc.revokeOnTail}
			if a.revokeOnTail {
				a.tailSiblingsChecked = make(chan struct{}, wireCatalogTailSize-1)
			}
			attempt.Store(a)
			before := pool.Stat().AcquireCount()
			start := time.Now()
			result := request(t.Context(), http.MethodGet, path, "", "", token)
			duration := time.Since(start)
			transactions := pool.Stat().AcquireCount() - before
			candidateMin, candidateMax := wireCatalogSize, wireCatalogSize
			if tc.more {
				candidateMin = tc.count + 1
				candidateMax = ((candidateMin + store.CatalogBatchSize - 1) / store.CatalogBatchSize) * store.CatalogBatchSize
			}
			candidateChecks := 0
			for i := range a.candidateChecks {
				n := int(a.candidateChecks[i].Load())
				candidateChecks += n
				if n > 1 || (i < candidateMin && n != 1) || (i >= candidateMax && n != 0) {
					t.Errorf("permission checks for canonical position %d = %d (required prefix %d, window ends at %d)", i+1, n, candidateMin, candidateMax)
				}
			}
			introspections, jtiChecks := a.introspections.Load(), a.jtiChecks.Load()
			viewerChecks, visibilityChecks := a.viewerChecks.Load(), a.visibilityChecks.Load()
			projectReads, registrations := a.projectReads.Load(), a.registrations.Load()
			wireCalls := int(introspections+jtiChecks+viewerChecks+visibilityChecks) + candidateChecks
			t.Logf("HTTP %d in %s with %s per wire stage: %d candidate Check, %d project viewer Check, %d project v_get Check, %d introspection, %d JTI (%d revoked), %d Kaname wire calls total, %d project resolves and %d registration owner calls, %d PostgreSQL acquisitions",
				result.status, duration, wireCatalogHopDelay, candidateChecks, viewerChecks, visibilityChecks, introspections, jtiChecks,
				a.revokedChecks.Load(), wireCalls, projectReads, registrations, transactions)
			registrationMax := tc.registrationMin
			if tc.more {
				registrationMax = candidateChecks
			}
			if transactions != 2 || viewerChecks != 1 || visibilityChecks != 0 || projectReads != 1 ||
				int(registrations) < tc.registrationMin || int(registrations) > registrationMax {
				t.Error("unexpected catalog, quota, parent, or registration stage count")
			}
			// One credential check admits the HTTP request, every permission
			// RPC revalidates it, and a completed scan checks it again. A
			// speculative candidate can be canceled before reaching Check.
			credentialMin, credentialMax := candidateChecks+3, candidateMax+3
			if tc.unavailable != 0 {
				credentialMin--
				credentialMax--
			}
			if int(jtiChecks) < credentialMin || introspections < jtiChecks || int(introspections) > credentialMax {
				t.Errorf("credential checks: introspection=%d JTI=%d, want each within [%d,%d]", introspections, jtiChecks, credentialMin, credentialMax)
			}
			if tc.revokeOnTail {
				var recorded bool
				err := admin.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM catalog_wire_revocations WHERE jti = $1)`, wireCatalogJTI).Scan(&recorded)
				if err != nil || !recorded || a.revokedChecks.Load() != 1 {
					t.Errorf("managed JTI revocation persisted=%t, observed by %d credential checks: %v", recorded, a.revokedChecks.Load(), err)
				}
			}
			if tc.wantStatus != http.StatusOK {
				result.fail(t, tc.wantStatus, tc.wantCode, tc.wantReason)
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
			for i, app := range page.GetApplications() {
				position := (i + 1) * tc.stride
				want := wireCatalogAppID(position)
				if app.GetId() != want || app.GetName() != fmt.Sprintf("app-%d", position) {
					t.Fatalf("application at result position %d: got %q (%q), want %q at canonical position %d", i+1, app.GetId(), app.GetName(), want, position)
				}
			}
		})
	}
	var quotaRate int
	err = admin.QueryRow(t.Context(), `SELECT refill_per_minute FROM iori.request_quotas
		WHERE account_id = $1 AND project_id = $2 AND subject_id = $3 AND NOT mutation`, catalogAccount, catalogProject, "user:"+catalogOwner).Scan(&quotaRate)
	if err != nil || quotaRate != 60 {
		t.Errorf("catalog quota row: refill %d, expected 60 for the interactive reader (%v)", quotaRate, err)
	}
}

func newWireCatalogKaname(t *testing.T, attempt *atomic.Pointer[wireCatalogAttempt]) (*access.Kaname, string) {
	t.Helper()
	token := wireCatalogToken(t)
	ca := assignmentCertificate(t, 1, nil, "")
	serverCertificate := assignmentCertificate(t, 2, &ca, "")
	clientCertificate := assignmentCertificate(t, 3, &ca, "spiffe://catalog.test/iori")
	roots := x509.NewCertPool()
	roots.AddCert(ca.Leaf)
	serveTLS := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{serverCertificate},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	introspection := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/internal/tokens/introspect" || r.ParseForm() != nil || r.PostForm.Get("token") != token {
			http.Error(w, "unexpected catalog introspection request", http.StatusBadRequest)
			return
		}
		attempt.Load().introspections.Add(1)
		if waitWireCatalogHop(r.Context()) == nil {
			// The session can be revoked while its signed access token is active.
			_, _ = w.Write([]byte(`{"active":true}`))
		}
	}))
	introspection.EnableHTTP2 = true
	introspection.TLS = serveTLS.Clone()
	introspection.StartTLS()
	t.Cleanup(introspection.Close)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	iam := grpc.NewServer(grpc.Creds(credentials.NewTLS(serveTLS)))
	managed := wireCatalogIAM{attempt: attempt}
	iamv1.RegisterInternalIAMServiceServer(iam, managed)
	iamv1.RegisterInternalSessionRevocationsServiceServer(iam, managed)
	done := make(chan error, 1)
	go func() { done <- iam.Serve(listener) }()
	t.Cleanup(func() {
		iam.Stop()
		if err := <-done; err != nil && err != grpc.ErrServerStopped {
			t.Error(err)
		}
	})
	authority, err := access.NewKaname(access.KanameConfig{
		Issuer: wireCatalogIssuer, Audience: wireCatalogAudience, PortalClientID: catalogClient,
		IAMAddress: listener.Addr().String(), IntrospectionURL: introspection.URL + "/internal/tokens/introspect",
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: "localhost", Certificates: []tls.Certificate{clientCertificate}},
		Timeout:   time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = authority.Close() })
	return authority, token
}

func wireCatalogToken(t *testing.T) string {
	t.Helper()
	now := time.Now()
	claims, err := json.Marshal(map[string]any{
		"iss": wireCatalogIssuer, "aud": wireCatalogAudience, "sub": catalogOwner, "jti": wireCatalogJTI,
		"client_id": catalogClient, "kaname_principal_type": "user", "kaname_principal_id": catalogOwner,
		"auth_time": now.Add(-time.Minute).Unix(), "acr": "2", "exp": now.Add(time.Minute).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	message := encode([]byte(`{"typ":"at+jwt","alg":"EdDSA","kid":"catalog-test"}`)) + "." + encode(claims)
	return message + "." + encode(ed25519.Sign(key, []byte(message)))
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/metricsgrant"
)

func TestPostgresGatewayBrowserSessions(t *testing.T) {
	ctx := t.Context()
	admin, firstPool, secondPool := sessionPostgresFixture(t)
	var databaseOID uint32
	if err := admin.QueryRow(ctx, `SELECT oid FROM pg_catalog.pg_database WHERE datname = current_database()`).Scan(&databaseOID); err != nil {
		t.Fatal(err)
	}
	wal := &cliSessionFixtureWAL{}
	wal.databaseOID.Store(databaseOID)
	config, binding := browserStorageTestProfile()
	scope, err := browserStorageScope(config, binding)
	if err != nil {
		t.Fatal(err)
	}
	peer := browserStorageFixtureTLS(t, metricsgrant.GatewayCaller)
	newReplica := func(pool *pgxpool.Pool, activeKey string) *SessionStore {
		t.Helper()
		handler, err := NewBrowserSessionHandler(pool, wal, config, binding)
		if err != nil {
			t.Fatal(err)
		}
		transport := browserStorageRoundTrip(func(r *http.Request) (*http.Response, error) {
			defer r.Body.Close()
			incoming := r.Clone(r.Context())
			incoming.TLS = peer
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, incoming)
			return response.Result(), nil
		})
		return browserStorageFixtureStore(t, activeKey, transport)
	}
	first, second := newReplica(firstPool, "prior"), newReplica(secondPool, "current")
	browser := newSessionToken()
	const page = "/console/projects"
	start, err := first.startRevisionSession(ctx, page, "192.0.2.12", browser)
	if err != nil {
		t.Fatal(err)
	}
	id, revision, err := second.findOAuthBrowser(ctx, start.OAuthState)
	if err != nil || !revision || !isSessionToken(id) {
		t.Fatal("second writer pool could not read the pending browser session", err)
	}
	idHash := sessionLookupDigest(sessionByID, id)
	assertOpaque := func(version int64, oauthHash []byte, secrets ...string) {
		t.Helper()
		var storedOAuth, storedBrowser, sealed []byte
		var storedVersion int64
		err := admin.QueryRow(ctx, `SELECT oauth_state_hash, revision_browser_hash, version, sealed
			FROM iori.cli_login_sessions WHERE scope = $1 AND session_hash = $2`, scope[:], idHash).
			Scan(&storedOAuth, &storedBrowser, &storedVersion, &sealed)
		if err != nil || !bytes.Equal(storedOAuth, oauthHash) || !bytes.Equal(storedBrowser, sessionLookupDigest(sessionByRevision, browser)) ||
			storedVersion != version || len(sealed) < 32 {
			t.Fatal("PostgreSQL did not store the expected opaque session row", err)
		}
		for _, secret := range secrets {
			if secret == "" || bytes.Contains(sealed, []byte(secret)) {
				t.Fatal("PostgreSQL session row exposed browser material")
			}
		}
	}
	assertOpaque(1, sessionLookupDigest(sessionByOAuth, start.OAuthState), id, browser, start.OAuthState, start.OAuthVerifier)

	cli, err := newPostgresSessionStorage(secondPool, wal, sessionScope{
		InstallationID: binding.InstallationID, Configuration: config, Issuer: binding.Issuer,
		Audience: binding.Audience, ClientID: binding.ClientID,
	}, storageTestKeys(t, "current"))
	if err != nil {
		t.Fatal(err)
	}
	var visible int
	if err := cli.scopedTransaction(ctx, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		err := tx.QueryRow(ctx, `SELECT count(*) FROM iori.cli_login_sessions WHERE scope = $1 AND session_hash = $2`, scope[:], idHash).Scan(&visible)
		return err == nil, err
	}); err != nil || visible != 0 {
		t.Fatal("the CLI database scope could see the browser session", err)
	}

	attempt, err := second.claimOAuth(ctx, start.OAuthState, browser)
	if err != nil || attempt.SessionID != id || attempt.Verifier != start.OAuthVerifier || attempt.revisionURL != page {
		t.Fatal("the second writer pool could not claim the persisted OAuth state", err)
	}
	assertOpaque(2, nil, id, browser, start.OAuthState, start.OAuthVerifier)
	const bearer = "synthetic-gateway-browser-session-bearer"
	identity := SessionIdentity{SubjectID: "user:qa", AccountID: "acc-test", ClientID: binding.ClientID, Audience: binding.Audience, ACR: "1"}
	if err := first.authenticate(ctx, attempt, SessionCredential{AccessToken: bearer, Identity: identity, ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	restarted := newReplica(secondPool, "current")
	proof, err := restarted.viewRevision(ctx, browser, page)
	if err != nil || proof == "" {
		t.Fatal("restarted Gateway could not recover the authenticated session", err)
	}
	current, err := restarted.liveRevision(ctx, browser)
	if err != nil {
		t.Fatal(err)
	}
	assertOpaque(3, nil, id, browser, start.OAuthState, start.OAuthVerifier, current.csrf, bearer, proof)
	if got, err := restarted.readRevisionCredential(ctx, browser, page, proof); err != nil || got.AccessToken != bearer || got.Identity != identity {
		t.Fatal("the persisted credential changed during replica switch", err)
	}

	wal.databaseOID.Store(databaseOID + 1)
	if _, err := restarted.readRevisionCredential(ctx, browser, page, proof); !errors.Is(err, ErrSessionUnavailable) {
		t.Fatal("browser session read accepted WAL admission for another database", err)
	}
	if _, err := second.startRevisionSession(ctx, page, "192.0.2.12", browser); !errors.Is(err, ErrSessionUnavailable) {
		t.Fatal("browser session replacement accepted WAL admission for another database", err)
	}
	wal.databaseOID.Store(databaseOID)
	assertOpaque(3, nil, bearer)
	replacement, err := second.startRevisionSession(ctx, page, "192.0.2.12", browser)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.readRevisionCredential(ctx, browser, page, proof); !errors.Is(err, ErrSessionNotFound) {
		t.Fatal("the prior browser proof survived replacement", err)
	}
	if replacementID, revision, err := first.findOAuthBrowser(ctx, replacement.OAuthState); err != nil || !revision || !isSessionToken(replacementID) || replacementID == id {
		t.Fatal("the replacement did not create a fresh ceremony readable from the first pool", err)
	}
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM iori.cli_login_sessions WHERE scope = $1 AND session_hash = $2`, scope[:], idHash).
		Scan(&visible); err != nil || visible != 0 {
		t.Fatal("the old browser session remained in PostgreSQL after replacement", err)
	}
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apihttp"
	"github.com/PRO-Robotech/iori/internal/appmetrics"
	"github.com/PRO-Robotech/iori/internal/cliportal"
	"github.com/PRO-Robotech/iori/internal/cliportal/portalroute"
	"github.com/PRO-Robotech/iori/internal/metricsgrant"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestBrowserPublicAPIMetrics(t *testing.T) {
	beforeRead := []string{"authenticate", metricsgrant.Action, "lookup", "confirm"}
	readAndRecheck := []string{"read", "lookup", "confirm", metricsgrant.Action}
	for _, tc := range []struct {
		name                  string
		deny, revokeAfterRead bool
		status                int
		events                []string
	}{
		{name: "read and recheck", status: http.StatusOK, events: slices.Concat(beforeRead, readAndRecheck)},
		{name: "denied by API before read", deny: true, status: http.StatusForbidden,
			events: []string{"authenticate", metricsgrant.Action, "v_readenvironment", "lookup", "confirm"}},
		{name: "revoked during read", revokeAfterRead: true, status: http.StatusForbidden,
			events: slices.Concat(beforeRead, readAndRecheck, []string{"v_readenvironment"})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			actor := access.Actor{
				SubjectID: "user:usr-00000000000000005", ClientID: consoleTestClient, AccountID: "acc-00000000000000006",
				DirectAudience: "https://" + routeTestHosts.Primary, Level: 2, ExpiresAt: time.Now().UTC().Add(5 * time.Minute).Truncate(time.Second),
			}
			gatewayAuthority := policyUser()
			gatewayAuthority.actor = actor
			gatewayAuthority.allow, gatewayAuthority.allowObject = metricsgrant.Action, "iori_environment:"+routeTestEnvironment
			var browserAPI http.Handler
			gateway, trust, publicKey := newBrowserTestGateway(t, NewPolicy(policyUser(), nil), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get(browserProfileHeader) != browserProfileValue {
					t.Error("Gateway did not select the browser profile on the private API request")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				browserAPI.ServeHTTP(w, r)
			}))
			target := browserTestMetricsTarget
			fixture := &browserPublicAPIFixture{
				t: t, actor: actor, trust: trust, publicKey: publicKey, deny: tc.deny, revokeAfterRead: tc.revokeAfterRead,
				address: store.Address{
					AccountID: target.AccountID, ProjectID: target.ProjectID, ApplicationID: target.ApplicationID, EnvironmentID: target.EnvironmentID,
				},
			}
			keys, err := service.NewPreconditionKeys("v1", map[string][]byte{"v1": make([]byte, 32)})
			if err != nil {
				t.Fatal(err)
			}
			svc, err := service.New(fixture, fixture, fixture, fixture, keys,
				service.SpecRules{CurrentVersion: spec.Version4, Normalize: spec.NormalizeV1})
			if err != nil {
				t.Fatal(err)
			}
			svc, err = svc.WithApplicationMetrics(fixture)
			if err != nil {
				t.Fatal(err)
			}
			public, err := apihttp.New(svc, fixture, false)
			if err != nil {
				t.Fatal(err)
			}
			profile, err := cliportal.NewBrowserProfile(consoleTestOrigin, cliportal.PostgresSessionBinding{
				InstallationID: trust.InstallationID, Issuer: "https://" + routeTestHosts.Kaname, Audience: trust.Origin, ClientID: actor.ClientID,
			})
			if err != nil {
				t.Fatal(err)
			}
			browserAPI, err = BrowserAPI(*profile, http.NotFoundHandler(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if len(r.Header.Values(browserProfileHeader)) != 0 || r.Header.Get("Cookie") != "" ||
					r.Header.Get(portalroute.ViewHeader) != "" || r.Header.Get("Authorization") != "Bearer "+consoleTestToken {
					t.Error("browser profile or browser session data reached the public API edge")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				public.ServeHTTP(w, r)
			}), func() bool { return true })
			if err != nil {
				t.Fatal(err)
			}
			sessions, err := cliportal.NewSessionStore(profile.Session)
			if err != nil {
				t.Fatal(err)
			}
			login := &consoleLogin{identity: cliportal.Identity{
				SubjectID: actor.SubjectID, ClientID: actor.ClientID, AccountID: actor.AccountID,
				Audience: actor.DirectAudience, ACR: "2", ExpiresAt: actor.ExpiresAt,
			}}
			handler, err := gateway.withBrowser(consoleTestOrigin, actor.ClientID, sessions, login, gatewayAuthority)
			if err != nil {
				t.Fatal(err)
			}
			browser := consolePeer{handler: handler}
			page := consoleTestPage + appmetrics.RequestRate
			browser.signIn(t, page)
			reply := browser.do(t, http.MethodGet, page+"/catalog", browser.proof(t, page), tc.status)
			if got := fixture.recordedEvents(); !slices.Equal(got, tc.events) {
				t.Fatalf("API calls %v, want %v", got, tc.events)
			}
			if gatewayAuthority.token != consoleTestToken ||
				!slices.Equal(gatewayAuthority.queries, []string{gatewayAuthority.allowObject + "#" + metricsgrant.Action}) {
				t.Fatal("the Gateway did not independently admit the exact metrics read")
			}
			if tc.status != http.StatusOK {
				if reply.Body.Len() != 0 {
					t.Fatal("denied browser read returned a body")
				}
				return
			}
			var view struct {
				appmetrics.Query
				Samples []appmetrics.Sample
				Unit    string
			}
			if err := json.Unmarshal(reply.Body.Bytes(), &view); err != nil || view.Metric != appmetrics.RequestRate ||
				view.Unit != "requests/s" || view.End-view.Start != 900 || view.Step != 60 ||
				!slices.Equal(view.Samples, []appmetrics.Sample{{Timestamp: view.Start + view.Step, Value: 12.5}}) {
				t.Fatalf("unexpected browser projection: %s (decode error %v)", reply.Body, err)
			}
		})
	}
}

type browserPublicAPIFixture struct {
	service.Repository
	t                     *testing.T
	actor                 access.Actor
	address               store.Address
	trust                 metricsgrant.Trust
	publicKey             ed25519.PublicKey
	deny, revokeAfterRead bool
	revoked               atomic.Bool
	mu                    sync.Mutex
	events                []string
}

func (f *browserPublicAPIFixture) record(event string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, event)
}

func (f *browserPublicAPIFixture) recordedEvents() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.events)
}

func (f *browserPublicAPIFixture) Authenticate(ctx context.Context, bearer string) (access.Actor, error) {
	f.record("authenticate")
	if bearer != consoleTestToken || access.TraceIDFromContext(ctx) == "" {
		f.t.Error("API admission received the wrong bearer or no trace")
		return access.Actor{}, access.ErrUnauthenticated
	}
	return f.actor, nil
}

func (f *browserPublicAPIFixture) Check(ctx context.Context, actor access.Actor, object, relation string) (bool, error) {
	f.record(relation)
	if actor != f.actor || object != "iori_environment:"+f.address.EnvironmentID || access.TraceIDFromContext(ctx) == "" {
		f.t.Error("API permission check was not bound to the authenticated actor and environment")
		return false, access.ErrUnavailable
	}
	switch relation {
	case metricsgrant.Action:
		return !f.deny && !f.revoked.Load(), nil
	case "v_readenvironment":
		return true, nil
	default:
		f.t.Errorf("unexpected API permission %q", relation)
		return false, access.ErrUnavailable
	}
}

func (f *browserPublicAPIFixture) GetEnvironment(_ context.Context, id string) (store.Environment, error) {
	f.record("lookup")
	if id != f.address.EnvironmentID {
		f.t.Errorf("unexpected environment lookup %q", id)
		return store.Environment{}, store.ErrNotFound
	}
	return store.Environment{Address: f.address, Confirmed: true}, nil
}

func (f *browserPublicAPIFixture) Confirmed(_ context.Context, address store.Address) (bool, error) {
	f.record("confirm")
	if address != f.address {
		f.t.Errorf("unexpected registration address %+v", address)
		return false, nil
	}
	return true, nil
}

func (*browserPublicAPIFixture) CheckWithEvidence(context.Context, store.Environment, *ioriv1.ApplicationSpec) (string, time.Time, error) {
	return "", time.Time{}, errors.New("unexpected manifest lookup")
}

func (f *browserPublicAPIFixture) Read(ctx context.Context, address store.Address, query appmetrics.Query) ([]appmetrics.Sample, error) {
	f.record("read")
	now := time.Now()
	raw, forwarded, ok := metricsgrant.Forward(ctx, f.trust, query, now)
	verified, valid := metricsgrant.Verify(raw, f.trust, f.publicKey, now)
	if address != f.address || !ok || !valid || forwarded != verified || verified.Target != browserTestMetricsTarget ||
		verified.Subject != f.actor.SubjectID || verified.ClientID != f.actor.ClientID || verified.ActorAccount != f.actor.AccountID ||
		verified.Query != query || query.Metric != appmetrics.RequestRate || query.End-query.Start != 900 || query.Step != 60 {
		f.t.Error("metrics reader did not receive the exact signed query, actor and registered address")
		return nil, appmetrics.ErrUnavailable
	}
	if f.revokeAfterRead {
		f.revoked.Store(true)
	}
	return []appmetrics.Sample{{Timestamp: query.Start + query.Step, Value: 12.5}}, nil
}

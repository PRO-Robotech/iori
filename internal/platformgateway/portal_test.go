// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

func TestPortalReadDispatcherSDKRoutes(t *testing.T) {
	const origin = "https://portal.invalid"
	const bearer = "portal-recipient"
	env := environments + "/" + routeTestEnvironment
	credential := func(context.Context) (ioriclient.Credential, error) {
		return ioriclient.Credential{Bearer: bearer, SubjectID: "user:actor", ClientID: "cli"}, nil
	}
	for _, tc := range []struct {
		name, target, object, permission, body string
		call                                   func(context.Context, *ioriclient.Client) error
	}{
		{"applications", applications + "?projectId=project", "project:project", "viewer", `{"applications":[]}`,
			func(ctx context.Context, c *ioriclient.Client) error {
				_, _, err := c.ListApplications(ctx, "project", ioriclient.CatalogPage{})
				return err
			}},
		{"environments", environments + "?applicationId=" + routeTestApplication, "iori_application:" + routeTestApplication,
			"v_listenvironments", `{"environments":[]}`, func(ctx context.Context, c *ioriclient.Client) error {
				_, _, err := c.ListEnvironments(ctx, routeTestApplication, ioriclient.CatalogPage{})
				return err
			}},
		{"history", env + "/specRevisions?pageSize=5", "iori_environment:" + routeTestEnvironment,
			"v_readspechistory", `{"specRevisions":[]}`, func(ctx context.Context, c *ioriclient.Client) error {
				_, _, err := c.ListSpecRevisions(ctx, routeTestEnvironment, 5, "")
				return err
			}},
		{"status", env + "/status?revision=7", "iori_environment:" + routeTestEnvironment, "v_readrevisionstatus",
			fmt.Sprintf(`{"address":{"accountId":"account","projectId":"project","applicationId":%q,"environmentId":%q},
			"revision":"7","desiredRevision":"7","evaluatedAt":"2026-12-20T06:00:00Z","state":"unassigned",
			"result":"wait","nextAction":"contact_platform_operator","pendingRouteRetirements":0,"diagnostics":[]}`,
				routeTestApplication, routeTestEnvironment), func(ctx context.Context, c *ioriclient.Client) error {
				revision := int64(7)
				_, _, err := c.GetRevisionStatus(ctx, routeTestEnvironment, &revision)
				return err
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			authority := policyUser()
			authority.allow, authority.allowObject = tc.permission, tc.object
			calls := 0
			dispatcher, err := NewPortalReadDispatcher(origin, authority, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if r.Method != http.MethodGet || r.URL.RequestURI() != tc.target || r.URL.Host != "" ||
					r.Host != "portal.invalid" || r.TLS != nil || r.Header.Get("Authorization") != "Bearer "+bearer {
					t.Errorf("unexpected request delivered to the public handler for %s", tc.name)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, tc.body)
			}))
			if err != nil {
				t.Fatal(err)
			}
			client, err := ioriclient.NewLocalReader(origin, credential, dispatcher)
			if err != nil {
				t.Fatal(err)
			}
			if err := tc.call(t.Context(), client); err != nil {
				t.Fatal(err)
			}
			if calls != 1 || authority.token != bearer || !slices.Equal(authority.queries, []string{tc.object + "#" + tc.permission}) {
				t.Fatalf("unexpected calls, token or Gateway permission checks: %d, %v", calls, authority.queries)
			}
		})
	}
}

func TestPortalReadDispatcherRejectsRequestsOutsideSDKRoutes(t *testing.T) {
	const origin = "https://portal.invalid"
	authority := policyUser()
	dispatcher, err := NewPortalReadDispatcher(origin, authority, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("disallowed request reached the API")
	}))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, method, target string
		body                 io.Reader
		mutate               func(*http.Request)
	}{
		{name: "method", method: http.MethodPost, target: origin + applications},
		{name: "other GET", target: origin + environments + "/" + routeTestEnvironment + "/specRevisions/7"},
		{name: "login", target: origin + "/cli/v1/oauth/callback"},
		{name: "non-TLS", target: "http://portal.invalid" + applications},
		{name: "other origin", target: "https://other.invalid" + applications},
		{name: "other port", target: "https://portal.invalid:444" + applications},
		{name: "host override", target: origin + applications, mutate: func(r *http.Request) { r.Host = "other.invalid" }},
		{name: "escaped path", target: origin + "/iori/v1/%61pplications"},
		{name: "fragment", target: origin + applications + "#fragment"},
		{name: "malformed query", target: origin + applications + "?projectId=%ZZ"},
		{name: "trailing question mark", target: origin + applications + "?"},
		{name: "body", target: origin + applications, body: strings.NewReader("unexpected")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := http.NewRequestWithContext(t.Context(), tc.method, tc.target, tc.body)
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("Authorization", "Bearer portal-recipient")
			if tc.mutate != nil {
				tc.mutate(r)
			}
			if resp, err := dispatcher.RoundTrip(r); resp != nil || (err != ErrInvalidRequest && err != ErrNotFound) {
				t.Fatalf("RoundTrip returned status or unexpected error: %v", err)
			}
		})
	}
	if authority.token != "" {
		t.Error("disallowed request was authenticated")
	}
}

func TestPortalReadDispatcherBoundsResponseAndObservesCancellation(t *testing.T) {
	const origin = "https://portal.invalid"
	for _, tc := range []struct {
		name string
		want error
	}{
		{"response limit", ErrUnavailable},
		{"cancellation", context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			authority := policyUser()
			authority.allow = "viewer"
			dispatcher, err := NewPortalReadDispatcher(origin, authority, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if _, ok := r.Context().Deadline(); !ok {
					t.Error("lost the request deadline")
				}
				for _, header := range []string{"Cookie", "X-Forwarded-User", "X-Iori-Revision-View", "Origin"} {
					if r.Header.Get(header) != "" {
						t.Errorf("forwarded caller-controlled header %s", header)
					}
				}
				if tc.want == context.Canceled {
					cancel()
					if r.Context().Err() != context.Canceled {
						t.Error("API handler did not receive cancellation")
					}
					w.WriteHeader(http.StatusOK)
					return
				}
				if n, err := w.Write(make([]byte, ioriclient.MaxResponseBytes)); n != ioriclient.MaxResponseBytes || err != nil {
					t.Fatalf("valid-length write: %d, %v", n, err)
				}
				if _, err := w.Write([]byte{0}); !errors.Is(err, ErrUnavailable) {
					t.Fatalf("expected response overflow, got %v", err)
				}
			}))
			if err != nil {
				t.Fatal(err)
			}
			ctx, timeout := context.WithTimeout(ctx, time.Second)
			defer timeout()
			r, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+applications+"?projectId=project", nil)
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("Authorization", "Bearer portal-recipient")
			r.Header.Set("Cookie", "portal=bogus")
			r.Header.Set("X-Forwarded-User", "other")
			r.Header.Set("X-Iori-Revision-View", "bogus")
			r.Header.Set("Origin", "https://other.invalid")
			if resp, err := dispatcher.RoundTrip(r); resp != nil || !errors.Is(err, tc.want) {
				t.Fatalf("RoundTrip error = %v, want %v", err, tc.want)
			}
		})
	}
}

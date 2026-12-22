// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformsecrets

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/kanameauthority"
)

func TestOAuthBrowserWriterUsesSeparateKVPaths(t *testing.T) {
	if !OAuthBrowser.Valid() {
		t.Fatal("browser must be a recognized enrollment purpose")
	}
	if _, err := OpenOAuthEnrollmentStore(OAuthBrowser, OAuthEnrollmentAgentSocket); err == nil {
		t.Fatal("standalone enrollment agent accepted browser purpose")
	}
	claim := OAuthEnrollmentClaim{Attempt: strings.Repeat("a", 32), Binding: strings.Repeat("b", 64)}
	metadata := map[string]any{
		"current_version": json.Number("1"),
		"versions":        map[string]any{"1": map[string]any{"deletion_time": "", "destroyed": false}},
	}
	var requests []string
	writer, err := OpenOAuthEnrollmentWriter(OAuthBrowser, func(_ context.Context, method, path string, _ []byte) (map[string]any, error) {
		requests = append(requests, method+" "+path)
		if method == http.MethodPost {
			return map[string]any{"version": json.Number("1")}, nil
		}
		return metadata, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.CreateClaim(t.Context(), claim); err != nil {
		t.Fatal(err)
	}
	if err := writer.CreateCredentials(t.Context(), OAuthEnrollmentCredentials{
		Claim: claim, Client: kanameauthority.InteractiveClientCredentials{
			ID: "ic-00000000000000000", ClientID: "oic-00000000000000000", ClientSecret: []byte(strings.Repeat("A", 43)),
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := writer.ConfirmCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(requests, []string{
		"POST platform-secrets/data/prt-iori/cli-oauth/browser/v1/claim",
		"POST platform-secrets/data/prt-iori/cli-oauth/browser/v1/credentials",
		"GET platform-secrets/metadata/prt-iori/cli-oauth/browser/v1/credentials",
	}) {
		t.Fatalf("unexpected browser enrollment paths: %v", requests)
	}
}

func TestOAuthAgentUsesExactCASPaths(t *testing.T) {
	for _, purpose := range []OAuthEnrollmentPurpose{OAuthPrimary, OAuthRegistration, OAuthVault} {
		t.Run(string(purpose), func(t *testing.T) {
			store, err := OpenOAuthEnrollmentStore(purpose, OAuthEnrollmentAgentSocket)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			claim := OAuthEnrollmentClaim{Attempt: strings.Repeat("a", 32), Binding: strings.Repeat("b", 64)}
			credentials := OAuthEnrollmentCredentials{Claim: claim, Client: kanameauthority.InteractiveClientCredentials{
				ID: "ic-00000000000000000", ClientID: "oic-00000000000000000", ClientSecret: []byte(strings.Repeat("A", 43)),
			}}
			defer clear(credentials.Client.ClientSecret)
			var mu sync.Mutex
			data := map[string]map[string]string{}
			const root = "/v1/platform-secrets/"
			const path = "/prt-iori/cli-oauth/"
			store.agent = localAgent(t, func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				if r.Host != "localhost" || r.URL.RawQuery != "" || r.Header.Get("X-Vault-Request") != "true" ||
					r.Header.Get("Authorization") != "" || r.Header.Get("X-Vault-Token") != "" {
					t.Error("request escaped the local Agent scope")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				relative, ok := strings.CutPrefix(r.URL.Path, root)
				section, leaf, scoped := strings.Cut(relative, path+string(purpose)+"/v1/")
				if !ok || !scoped || (leaf != "claim" && leaf != "credentials") {
					t.Error("incorrect OpenBao OAuth enrollment path")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				switch {
				case r.Method == http.MethodGet && section == "metadata":
					if data[leaf] != nil {
						fmt.Fprint(w, `{"data":{"current_version":1,"versions":{"1":{"destroyed":false,"deletion_time":""}}}}`)
						return
					}
				case r.Method == http.MethodGet && section == "data":
					if fields := data[leaf]; fields != nil {
						raw, _ := json.Marshal(fields)
						fmt.Fprintf(w, `{"data":{"metadata":{"version":1,"destroyed":false,"deletion_time":""},"data":%s}}`, raw)
						return
					}
				case r.Method == http.MethodPost && section == "data":
					var request struct {
						Options map[string]int    `json:"options"`
						Data    map[string]string `json:"data"`
					}
					decoder := json.NewDecoder(r.Body)
					decoder.DisallowUnknownFields()
					err := decoder.Decode(&request)
					cas, present := request.Options["cas"]
					if err != nil || !present || cas != 0 || len(request.Options) != 1 || data[leaf] != nil ||
						request.Data["attempt"] != claim.Attempt || request.Data["binding"] != claim.Binding {
						t.Error("OAuth enrollment was not an exact CAS-zero write")
						w.WriteHeader(http.StatusConflict)
						return
					}
					if leaf == "claim" && len(request.Data) != 2 || leaf == "credentials" && (len(request.Data) != 5 ||
						request.Data["resource_id"] != credentials.Client.ID || request.Data["client_id"] != credentials.Client.ClientID ||
						request.Data["client_secret"] != string(credentials.Client.ClientSecret)) {
						t.Error("OAuth storage changed the credential envelope")
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					data[leaf] = request.Data
					w.WriteHeader(http.StatusBadGateway)
					fmt.Fprint(w, `{"errors":["fixture private backing-store error"]}`)
					return
				default:
					t.Error("unexpected method on an OAuth enrollment path")
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				w.WriteHeader(http.StatusNotFound)
				fmt.Fprint(w, `{"errors":[]}`)
			})
			if _, err := store.ReadClaim(t.Context()); !errors.Is(err, ErrNotFound) {
				t.Fatal("absent exact claim was not confirmed")
			}
			if _, err := store.ReadCredentials(t.Context()); !errors.Is(err, ErrNotFound) {
				t.Fatal("absent exact credentials were not confirmed")
			}
			if err := store.CreateClaim(t.Context(), claim); err == nil || strings.Contains(err.Error(), "private") {
				t.Fatal("unconfirmed write accepted or backing-store error exposed")
			}
			if observed, err := store.ReadClaim(t.Context()); err != nil || observed != claim {
				t.Fatal("could not read back the exact stored claim")
			}
			if err := store.CreateCredentials(t.Context(), credentials); err == nil || strings.Contains(err.Error(), "private") {
				t.Fatal("unconfirmed write accepted or backing-store error exposed")
			}
			observed, err := store.ReadCredentials(t.Context())
			defer clear(observed.Client.ClientSecret)
			if err != nil || observed.Claim != claim || observed.Client.ID != credentials.Client.ID ||
				observed.Client.ClientID != credentials.Client.ClientID || !bytes.Equal(observed.Client.ClientSecret, credentials.Client.ClientSecret) {
				t.Fatal("could not read back the exact stored credentials")
			}
		})
	}
}

func TestOAuthAgentRejectsUnconfirmedAbsence(t *testing.T) {
	for _, tc := range []struct {
		name string
		code int
		body string
	}{
		{"tombstone", 404, `{"errors":[],"data":{"metadata":{"version":1,"destroyed":true}}}`},
		{"permission denied", 403, `{"errors":["fixture private backing-store error"]}`},
		{"KV version two", 200, `{"data":{"current_version":2,"versions":{"1":{"destroyed":false,"deletion_time":""}}}}`},
		{"scheduled deletion", 200, `{"data":{"current_version":1,"versions":{"1":{"destroyed":false,"deletion_time":"2026-12-16T00:00:00Z"}}}}`},
		{"duplicate errors", 404, `{"errors":["fixture private backing-store error"],"errors":[]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, err := OpenOAuthEnrollmentStore(OAuthPrimary, OAuthEnrollmentAgentSocket)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			store.agent = localAgent(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/v1/platform-secrets/metadata/prt-iori/cli-oauth/primary/v1/claim" {
					t.Error("unconfirmed metadata advanced to the data path")
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.code)
				fmt.Fprint(w, tc.body)
			})
			if _, err := store.ReadClaim(t.Context()); err == nil || errors.Is(err, ErrNotFound) || strings.Contains(err.Error(), "private") {
				t.Fatal("invalid metadata reported as missing or exposed")
			}
		})
	}
}

func TestOAuthAgentWaitsForReadOnlyAutoAuth(t *testing.T) {
	store, err := OpenOAuthEnrollmentStore(OAuthPrimary, OAuthEnrollmentAgentSocket)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var requests atomic.Int32
	store.agent = localAgent(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodGet || !strings.HasSuffix(r.URL.Path, "/primary/v1/claim") {
			t.Error("Agent readiness attempted to mutate OAuth enrollment")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if requests.Add(1) == 1 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `{"errors":[]}`)
	})
	if err := store.AwaitReady(t.Context()); err != nil || requests.Load() != 3 {
		t.Fatalf("Agent readiness did not wait for a confirmed exact read: %v", err)
	}
}

func TestOAuthAgentReadinessReportsOnlyAllowlistedCauses(t *testing.T) {
	const private = "fixture-private-identity-token"
	for _, tc := range []struct {
		name, code string
		status     int
		transport  error
	}{
		{name: "unix socket unavailable", code: "unix-socket-unavailable", transport: &net.OpError{
			Op: "dial", Net: "unix", Addr: &net.UnixAddr{Name: private, Net: "unix"},
			Err: &os.SyscallError{Syscall: "connect", Err: syscall.ECONNREFUSED},
		}},
		{name: "transport timeout", code: "transport-timeout", transport: fmt.Errorf("%s: %w", private, os.ErrDeadlineExceeded)},
		{name: "unauthorized", code: "http-401", status: http.StatusUnauthorized},
		{name: "forbidden", code: "http-403", status: http.StatusForbidden},
		{name: "rate limited", code: "http-429", status: http.StatusTooManyRequests},
		{name: "server error", code: "http-5xx", status: http.StatusServiceUnavailable},
		{name: "unknown transport", transport: errors.New(private + " http-403 unix-socket-unavailable")},
		{name: "unknown retry status", status: 600},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			body := &oauthUnreadResponseBody{t: t}
			store := OAuthEnrollmentStore{prefix: private + "/", agent: agentStore{client: &http.Client{
				Transport: oauthRoundTripper(func(request *http.Request) (*http.Response, error) {
					if request.Method != http.MethodGet || !strings.HasSuffix(request.URL.Path, "/metadata/"+private+"/claim") {
						t.Error("readiness retried a different request")
					}
					if tc.transport != nil {
						return nil, tc.transport
					}
					return &http.Response{StatusCode: tc.status, Status: private, Body: body}, nil
				}),
			}}}
			ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
			defer cancel()
			err := store.AwaitReady(ctx)
			if !errors.Is(ctx.Err(), context.DeadlineExceeded) || !errors.Is(err, errOAuthAgentNotReady) ||
				OAuthAgentReadinessReasonOf(err).Code() != tc.code || err.Error() != errOAuthAgentNotReady.Error() ||
				errors.Is(err, tc.transport) {
				t.Fatal("readiness lost the allowlisted cause or retained transport details")
			}
			if tc.status != 0 && !body.closed {
				t.Fatal("readiness did not close the rejected response")
			}
		})
	}
}

type oauthRoundTripper func(*http.Request) (*http.Response, error)

func (fn oauthRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) { return fn(req) }

type oauthUnreadResponseBody struct {
	t      *testing.T
	closed bool
}

func (b *oauthUnreadResponseBody) Read([]byte) (int, error) {
	b.t.Fatal("readiness read the body of a rejected response")
	return 0, errors.New("unreachable response read")
}

func (b *oauthUnreadResponseBody) Close() error {
	b.closed = true
	return nil
}

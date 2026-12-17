// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func TestNativeApplicationWorkloadReads(t *testing.T) {
	f, input, profile := nativeWorkloadRouteFixture(t)
	app, candidate, key := nativeApplicationWorkloadFixture(input)
	cfg := nativeWorkloadRouteConfig(input)
	cfg.NativeWorkloads.ProofCallerURI = workloadTargetOtherPeer
	const targetReader = "spiffe://test.example/iori/target-reader"
	cfg.NativeWorkloads.RuntimeCallerURI = targetReader
	var global, catalog, history atomic.Int32
	cfg.NativeWorkloads.List = func(context.Context, string) (NativeWorkloadPage, error) {
		global.Add(1)
		return NativeWorkloadPage{}, nil
	}
	cfg.NativeWorkloads.History = func(context.Context, string) (NativeWorkloadKeyPage, error) {
		global.Add(1)
		return NativeWorkloadKeyPage{}, nil
	}
	cfg.NativeWorkloads.ListApplication = func(ctx context.Context, got NativeWorkloadApplication) (NativeWorkloadPage, error) {
		catalog.Add(1)
		if _, deadline := ctx.Deadline(); got != app || !deadline {
			return NativeWorkloadPage{}, vaultkv.ErrUnavailable
		}
		return NativeWorkloadPage{Candidates: []NativeWorkloadCandidate{candidate}, UnavailableApplications: []NativeWorkloadApplication{app}}, nil
	}
	cfg.NativeWorkloads.ApplicationHistory = func(ctx context.Context, got NativeWorkloadApplication, after string) (NativeWorkloadKeyPage, error) {
		history.Add(1)
		if _, deadline := ctx.Deadline(); got != app || !deadline {
			return NativeWorkloadKeyPage{}, vaultkv.ErrUnavailable
		}
		switch after {
		case "":
			return NativeWorkloadKeyPage{Entries: []NativeWorkloadKey{key}, NextClientID: key.ClientID}, nil
		case key.ClientID:
			return NativeWorkloadKeyPage{}, nil
		default:
			return NativeWorkloadKeyPage{}, vaultkv.ErrUnavailable
		}
	}
	handler, err := NewProjectionAuthorityHandler(f.authority(t, profile), cfg)
	if err != nil {
		t.Fatal(err)
	}
	clientFor := func(peer string) *NativeWorkloadCatalogClient {
		t.Helper()
		client, err := NewNativeWorkloadCatalogClient(roleOwnerTestTLSClient(t, peer, handler.ServeHTTP), input.InstallationID, input.VaultProfileDigest)
		if err != nil {
			t.Fatal(err)
		}
		return client
	}
	client := clientFor(workloadTargetOtherPeer)
	if got, err := client.ReadApplicationWorkloads(t.Context(), app); err != nil || got.NextProjectID != "" ||
		!slices.Equal(got.Candidates, []NativeWorkloadCandidate{candidate}) || !slices.Equal(got.UnavailableApplications, []NativeWorkloadApplication{app}) {
		t.Fatalf("application candidates = %+v, %v", got, err)
	}
	first, err := client.ReadApplicationWorkloadKeys(t.Context(), app, "")
	if err != nil || first.NextClientID != key.ClientID || !slices.Equal(first.Entries, []NativeWorkloadKey{key}) {
		t.Fatalf("application history = %+v, %v", first, err)
	}
	if got, err := client.ReadApplicationWorkloadKeys(t.Context(), app, first.NextClientID); err != nil || got.Entries == nil ||
		len(got.Entries) != 0 || got.NextClientID != "" {
		t.Fatalf("application history after cursor = %+v, %v", got, err)
	}
	if _, err := client.ReadApplicationWorkloads(t.Context(), NativeWorkloadApplication{}); !errors.Is(err, vaultkv.ErrInvalid) {
		t.Fatalf("empty application was accepted: %v", err)
	}
	if _, err := client.ReadApplicationWorkloadKeys(t.Context(), app, app.ProjectID); !errors.Is(err, vaultkv.ErrInvalid) {
		t.Fatalf("project cursor was accepted for history: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	assertApplicationReadsUnavailable(t, ctx, client, app)
	assertApplicationReadsUnavailable(t, t.Context(), clientFor(targetReader), app)

	catalogRequest := nativeWorkloadCatalogRequest{
		Version: projectionAuthorityVersion, AttemptID: candidate.DeploymentUID,
		InstallationID: input.InstallationID, VaultProfileDigest: input.VaultProfileDigest,
	}
	for _, tc := range []struct {
		read func(context.Context, []byte) ([]byte, int, error)
		body []byte
	}{
		{client.client.PostStatus, mustNativeWorkloadJSON(t, catalogRequest)},
		{client.history.PostStatus, historyRequestBody(t, input.InstallationID, input.VaultProfileDigest)},
	} {
		for _, invalid := range []string{
			`{"application":null,`, `{"application":{},`,
			`{"application":{"accountId":"acc0123456789abcdefg","applicationId":"*","projectId":"prj0123456789abcdefg"},`,
		} {
			if _, status, err := tc.read(t.Context(), append([]byte(invalid), tc.body[1:]...)); err != nil || status != http.StatusBadRequest {
				t.Fatalf("malformed application reached handler: %d, %v", status, err)
			}
		}
	}
	catalogRequest.Application, catalogRequest.AfterProjectID = &app, app.ProjectID
	if _, status, err := client.client.PostStatus(t.Context(), mustNativeWorkloadJSON(t, catalogRequest)); err != nil || status != http.StatusBadRequest {
		t.Fatalf("application request with a project cursor reached handler: %d, %v", status, err)
	}
	if global.Load() != 0 || catalog.Load() != 1 || history.Load() != 2 {
		t.Fatalf("unexpected backend reads: global=%d catalog=%d history=%d", global.Load(), catalog.Load(), history.Load())
	}
	if _, err := client.ReadNativeWorkloads(t.Context(), ""); err != nil {
		t.Fatalf("legacy catalog access changed: %v", err)
	}
	if _, err := client.ReadNativeWorkloadKeys(t.Context(), ""); err != nil {
		t.Fatalf("legacy history access changed: %v", err)
	}
	if global.Load() != 2 || catalog.Load() != 1 || history.Load() != 2 {
		t.Fatalf("omitting application no longer dispatches legacy operations: global=%d catalog=%d history=%d",
			global.Load(), catalog.Load(), history.Load())
	}
}

func TestNativeApplicationWorkloadServerRejectsUnscopedResults(t *testing.T) {
	f, input, profile := nativeWorkloadRouteFixture(t)
	app, candidate, key := nativeApplicationWorkloadFixture(input)
	for _, tc := range []string{"missing callbacks", "foreign application", "foreign uncertainty and invalid cursor"} {
		t.Run(tc, func(t *testing.T) {
			cfg := nativeWorkloadRouteConfig(input)
			var global atomic.Int32
			cfg.NativeWorkloads.List = func(context.Context, string) (NativeWorkloadPage, error) {
				global.Add(1)
				return NativeWorkloadPage{}, nil
			}
			cfg.NativeWorkloads.History = func(context.Context, string) (NativeWorkloadKeyPage, error) {
				global.Add(1)
				return NativeWorkloadKeyPage{}, nil
			}
			if tc != "missing callbacks" {
				foreignApp := app
				foreignApp.ApplicationID = "iap-123456789abcdefgh"
				foreignKey := key
				foreignKey.ApplicationID = foreignApp.ApplicationID
				page := NativeWorkloadPage{}
				switch tc {
				case "foreign application":
					foreign := candidate
					foreign.Identity.ApplicationID = foreignApp.ApplicationID
					page.Candidates = []NativeWorkloadCandidate{foreign}
				case "foreign uncertainty and invalid cursor":
					page.UnavailableApplications = []NativeWorkloadApplication{foreignApp}
					foreignKey = key
				}
				cfg.NativeWorkloads.ListApplication = func(context.Context, NativeWorkloadApplication) (NativeWorkloadPage, error) {
					return page, nil
				}
				cfg.NativeWorkloads.ApplicationHistory = func(context.Context, NativeWorkloadApplication, string) (NativeWorkloadKeyPage, error) {
					cursor := foreignKey.ClientID
					if tc == "foreign uncertainty and invalid cursor" {
						cursor = historyKey(2).ClientID
					}
					return NativeWorkloadKeyPage{Entries: []NativeWorkloadKey{foreignKey}, NextClientID: cursor}, nil
				}
			}
			handler, err := NewProjectionAuthorityHandler(f.authority(t, profile), cfg)
			if err != nil {
				t.Fatal(err)
			}
			transport := roleOwnerTestTLSClient(t, workloadTargetTestPeer, handler.ServeHTTP)
			client, err := NewNativeWorkloadCatalogClient(transport, input.InstallationID, input.VaultProfileDigest)
			if err != nil {
				t.Fatal(err)
			}
			catalogRequest := nativeWorkloadCatalogRequest{Version: projectionAuthorityVersion, AttemptID: candidate.DeploymentUID,
				InstallationID: input.InstallationID, VaultProfileDigest: input.VaultProfileDigest, Application: &app}
			historyRequest := nativeWorkloadHistoryRequest{Version: projectionAuthorityVersion, AttemptID: candidate.DeploymentUID,
				InstallationID: input.InstallationID, VaultProfileDigest: input.VaultProfileDigest, Application: &app}
			if _, status, err := client.client.PostStatus(t.Context(), mustNativeWorkloadJSON(t, catalogRequest)); err != nil || status != http.StatusServiceUnavailable {
				t.Fatalf("invalid scoped catalog returned %d, %v", status, err)
			}
			if _, status, err := client.history.PostStatus(t.Context(), mustNativeWorkloadJSON(t, historyRequest)); err != nil || status != http.StatusServiceUnavailable {
				t.Fatalf("invalid scoped history returned %d, %v", status, err)
			}
			if global.Load() != 0 {
				t.Fatalf("scoped request triggered %d global reads", global.Load())
			}
		})
	}
}

func TestNativeApplicationWorkloadClientBindsResultsAndScopeDigest(t *testing.T) {
	_, input, _ := nativeWorkloadRouteFixture(t)
	app, candidate, key := nativeApplicationWorkloadFixture(input)
	for _, tc := range []string{"foreign account", "foreign project", "foreign application", "project cursor", "digest omits application"} {
		t.Run(tc, func(t *testing.T) {
			transport := roleOwnerTestTLS(t, func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
					return
				}
				cand, record := candidate, key
				switch tc {
				case "foreign account":
					cand.Identity.AccountID, record.AccountID = "acc123456789abcdefgh", "acc123456789abcdefgh"
				case "foreign project":
					cand.Identity.ProjectID, record.ProjectID = "prj123456789abcdefgh", "prj123456789abcdefgh"
				case "foreign application":
					cand.Identity.ApplicationID, record.ApplicationID = "iap-123456789abcdefgh", "iap-123456789abcdefgh"
				}
				digest := taggedSHA256(body)
				var reply any
				switch r.URL.Path {
				case NativeWorkloadCatalogPath:
					var request nativeWorkloadCatalogRequest
					if !jwsv1.DecodeCanonical(body, &request) || request.Application == nil || *request.Application != app {
						t.Error("catalog client omitted scope")
						return
					}
					page := NativeWorkloadPage{Candidates: []NativeWorkloadCandidate{cand}}
					if tc == "project cursor" {
						page.NextProjectID = app.ProjectID
					}
					if tc == "digest omits application" {
						request.Application = nil
						legacy, _ := projectionAuthorityJSON(request)
						digest = taggedSHA256(legacy)
					}
					reply = nativeWorkloadCatalogReply{Version: request.Version, AttemptID: request.AttemptID, RequestDigest: digest, NativeWorkloadPage: page}
				case NativeWorkloadHistoryPath:
					var request nativeWorkloadHistoryRequest
					if !jwsv1.DecodeCanonical(body, &request) || request.Application == nil || *request.Application != app {
						t.Error("history client omitted scope")
						return
					}
					page := NativeWorkloadKeyPage{Entries: []NativeWorkloadKey{record}}
					if tc == "project cursor" {
						page.NextClientID = app.ProjectID
					}
					if tc == "digest omits application" {
						request.Application = nil
						legacy, _ := projectionAuthorityJSON(request)
						digest = taggedSHA256(legacy)
					}
					reply = nativeWorkloadHistoryReply{Version: request.Version, AttemptID: request.AttemptID, RequestDigest: digest, NativeWorkloadKeyPage: page}
				default:
					t.Error("unexpected endpoint")
					return
				}
				raw, err := projectionAuthorityJSON(reply)
				if err != nil {
					t.Error(err)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(raw)
			})
			client, err := NewNativeWorkloadCatalogClient(transport, input.InstallationID, input.VaultProfileDigest)
			if err != nil {
				t.Fatal(err)
			}
			assertApplicationReadsUnavailable(t, t.Context(), client, app)
		})
	}
}

func nativeApplicationWorkloadFixture(input RuntimeBindingRequest) (NativeWorkloadApplication, NativeWorkloadCandidate, NativeWorkloadKey) {
	identity := input.identity()
	app := NativeWorkloadApplication{AccountID: identity.AccountID, ProjectID: identity.ProjectID, ApplicationID: identity.ApplicationID}
	candidate := NativeWorkloadCandidate{Identity: identity, DeploymentUID: "190208ba-3877-448b-a182-258cbe522263", Generation: 1, Revision: 1}
	key := historyKey(1)
	key.AccountID, key.ProjectID, key.ApplicationID = app.AccountID, app.ProjectID, app.ApplicationID
	return app, candidate, key
}

func mustNativeWorkloadJSON(t *testing.T, value any) []byte {
	t.Helper()
	body, err := projectionAuthorityJSON(value)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func assertApplicationReadsUnavailable(t *testing.T, ctx context.Context, client *NativeWorkloadCatalogClient, app NativeWorkloadApplication) {
	t.Helper()
	if page, err := client.ReadApplicationWorkloads(ctx, app); page.Candidates != nil || !errors.Is(err, vaultkv.ErrUnavailable) {
		t.Fatalf("scoped candidates = %+v, %v", page, err)
	}
	if page, err := client.ReadApplicationWorkloadKeys(ctx, app, ""); page.Entries != nil || !errors.Is(err, vaultkv.ErrUnavailable) {
		t.Fatalf("scoped history = %+v, %v", page, err)
	}
}

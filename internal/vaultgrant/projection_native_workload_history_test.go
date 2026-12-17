// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func TestNativeWorkloadHistoryBindsPeerProfileAndCursor(t *testing.T) {
	f, input, profile := nativeWorkloadRouteFixture(t)
	old := historyKey(1)
	current := historyKey(2)
	old.Retired, current.Generation = true, 1<<53+1
	old.SelectedClientID = current.ClientID
	want := NativeWorkloadKeyPage{Entries: []NativeWorkloadKey{old, current}, NextClientID: current.ClientID}
	cfg := nativeWorkloadRouteConfig(input)
	var visits atomic.Int32
	cfg.NativeWorkloads.History = func(_ context.Context, after string) (NativeWorkloadKeyPage, error) {
		visits.Add(1)
		switch after {
		case "":
			return want, nil
		case want.NextClientID:
			return NativeWorkloadKeyPage{}, nil
		default:
			return NativeWorkloadKeyPage{}, vaultkv.ErrUnavailable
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
	got, err := client.ReadNativeWorkloadKeys(t.Context(), "")
	if err != nil || got.NextClientID != want.NextClientID || !slices.Equal(got.Entries, want.Entries) {
		t.Fatalf("history changed identity, retirement, generation, or cursor: %+v, %v", got, err)
	}
	got, err = client.ReadNativeWorkloadKeys(t.Context(), got.NextClientID)
	if err != nil || got.Entries == nil || len(got.Entries) != 0 || got.NextClientID != "" {
		t.Fatalf("terminal history must be an explicit empty page: %+v, %v", got, err)
	}
	if got, err := client.ReadNativeWorkloadKeys(t.Context(), "prj0123456789abcdefg"); got.Entries != nil || !errors.Is(err, vaultkv.ErrInvalid) {
		t.Fatalf("accepted an invalid history cursor: %+v, %v", got, err)
	}
	if got, err := client.ReadNativeWorkloadKeys(t.Context(), historyKey(3).ClientID); got.Entries != nil || !errors.Is(err, vaultkv.ErrUnavailable) {
		t.Fatalf("backend failure appeared to be an empty history: %+v, %v", got, err)
	}
	for _, tc := range []struct{ peer, installation, digest string }{
		{workloadTargetOtherPeer, input.InstallationID, input.VaultProfileDigest},
		{workloadTargetTestPeer, "different-installation", input.VaultProfileDigest},
		{workloadTargetTestPeer, input.InstallationID, issuerTestDigest("different Vault profile")},
	} {
		client, err := NewNativeWorkloadCatalogClient(roleOwnerTestTLSClient(t, tc.peer, handler.ServeHTTP), tc.installation, tc.digest)
		if err != nil {
			t.Fatal(err)
		}
		if _, status, err := client.history.PostStatus(t.Context(), historyRequestBody(t, tc.installation, tc.digest)); status != http.StatusForbidden || err != nil {
			t.Fatalf("foreign peer or profile reached history: %d, %v", status, err)
		}
	}
	if visits.Load() != 3 {
		t.Fatalf("unexpected history callback count: %d", visits.Load())
	}
}

func TestNativeWorkloadHistoryLeavesCatalogAvailableWhenDisabled(t *testing.T) {
	f, input, profile := nativeWorkloadRouteFixture(t)
	handler, err := NewProjectionAuthorityHandler(f.authority(t, profile), nativeWorkloadRouteConfig(input))
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewNativeWorkloadCatalogClient(roleOwnerTestTLSClient(t, workloadTargetTestPeer, handler.ServeHTTP),
		input.InstallationID, input.VaultProfileDigest)
	if err != nil {
		t.Fatal(err)
	}
	if _, status, err := client.history.PostStatus(t.Context(), historyRequestBody(t, input.InstallationID, input.VaultProfileDigest)); status != http.StatusNotFound || err != nil {
		t.Fatalf("optional history is available: HTTP %d, %v", status, err)
	}
	if page, err := client.ReadNativeWorkloads(t.Context(), ""); err != nil || page.Candidates == nil || len(page.Candidates) != 0 {
		t.Fatalf("optional history broke native catalog access: %+v, %v", page, err)
	}
}

func TestNativeWorkloadHistoryRejectsReplayedPage(t *testing.T) {
	_, input, _ := nativeWorkloadRouteFixture(t)
	var mu sync.Mutex
	var previous []byte
	transport := roleOwnerTestTLS(t, func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		var request nativeWorkloadHistoryRequest
		if err != nil || !jwsv1.DecodeCanonical(body, &request) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if previous == nil {
			previous, err = projectionAuthorityJSON(nativeWorkloadHistoryReply{
				Version: request.Version, AttemptID: request.AttemptID, RequestDigest: taggedSHA256(body),
				NativeWorkloadKeyPage: NativeWorkloadKeyPage{Entries: []NativeWorkloadKey{historyKey(1)}},
			})
			if err != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		reply := previous
		if request.AfterClientID != "" {
			var replay nativeWorkloadHistoryReply
			if !jwsv1.DecodeCanonical(previous, &replay) {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			replay.AttemptID = request.AttemptID
			reply, err = projectionAuthorityJSON(replay)
			if err != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
		}
		_, _ = w.Write(reply)
	})
	client, err := NewNativeWorkloadCatalogClient(transport, input.InstallationID, input.VaultProfileDigest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReadNativeWorkloadKeys(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	if page, err := client.ReadNativeWorkloadKeys(t.Context(), ""); page.Entries != nil || !errors.Is(err, vaultkv.ErrUnavailable) {
		t.Fatalf("accepted a history response to an earlier challenge: %+v, %v", page, err)
	}
	if page, err := client.ReadNativeWorkloadKeys(t.Context(), historyKey(0).ClientID); page.Entries != nil || !errors.Is(err, vaultkv.ErrUnavailable) {
		t.Fatalf("accepted a history response with a foreign request digest: %+v, %v", page, err)
	}
}

func TestNativeWorkloadHistoryValidatesPageAndWire(t *testing.T) {
	if !(NativeWorkloadKeyPage{Entries: []NativeWorkloadKey{}}).valid("", nil) {
		t.Fatal("explicit empty history was rejected")
	}
	full := make([]NativeWorkloadKey, store.MaxWorkloadEnrollmentHistoryPage)
	for i := range full {
		full[i] = historyKey(i + 1)
	}
	if !(NativeWorkloadKeyPage{Entries: full, NextClientID: full[len(full)-1].ClientID}).valid(historyKey(0).ClientID, nil) {
		t.Fatal("full sorted history page was rejected")
	}
	for _, tc := range []struct {
		name string
		edit func(*NativeWorkloadKeyPage)
	}{
		{"null entries", func(p *NativeWorkloadKeyPage) { p.Entries, p.NextClientID = nil, "" }},
		{"empty continuation", func(p *NativeWorkloadKeyPage) { p.Entries = []NativeWorkloadKey{} }},
		{"too many entries", func(p *NativeWorkloadKeyPage) { p.Entries = append(slices.Clone(full), historyKey(len(full)+1)) }},
		{"wrong project kind", func(p *NativeWorkloadKeyPage) { p.Entries[0].ProjectID = p.Entries[0].AccountID }},
		{"wrong application kind", func(p *NativeWorkloadKeyPage) { p.Entries[0].ApplicationID = p.Entries[0].AccountID }},
		{"wrong subject kind", func(p *NativeWorkloadKeyPage) { p.Entries[0].SubjectID = "user:sva0123456789abcdefg" }},
		{"wrong account kind", func(p *NativeWorkloadKeyPage) { p.Entries[0].AccountID = p.Entries[0].ProjectID }},
		{"wrong client kind", func(p *NativeWorkloadKeyPage) { p.Entries[0].ClientID = p.Entries[0].AccountID }},
		{"repeated client", func(p *NativeWorkloadKeyPage) { p.Entries[1] = p.Entries[0] }},
		{"unordered", func(p *NativeWorkloadKeyPage) { p.Entries[0], p.Entries[1] = p.Entries[1], p.Entries[0] }},
		{"at cursor", func(p *NativeWorkloadKeyPage) { p.Entries[0].ClientID = historyKey(0).ClientID }},
		{"cursor skips keys", func(p *NativeWorkloadKeyPage) { p.NextClientID = historyKey(3).ClientID }},
		{"zero generation", func(p *NativeWorkloadKeyPage) { p.Entries[0].Generation = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			page := NativeWorkloadKeyPage{Entries: []NativeWorkloadKey{historyKey(1), historyKey(2)}, NextClientID: historyKey(2).ClientID}
			tc.edit(&page)
			if page.valid(historyKey(0).ClientID, nil) {
				t.Fatal("invalid history page was accepted")
			}
		})
	}
	wire, err := projectionAuthorityJSON(historyKey(1))
	if err != nil {
		t.Fatal(err)
	}
	for _, edit := range []struct{ old, replacement string }{
		{`,"retired":false`, ""},
		{`"retired":false`, `"retired":null`},
		{`"generation":"1"`, `"generation":1`},
	} {
		changed := bytes.Replace(wire, []byte(edit.old), []byte(edit.replacement), 1)
		var key NativeWorkloadKey
		if bytes.Equal(wire, changed) || jwsv1.DecodeCanonical(changed, &key) {
			t.Fatalf("invalid retirement or generation wire was accepted: %s", changed)
		}
	}
}

func historyKey(n int) NativeWorkloadKey {
	clientID := fmt.Sprintf("soc%017d", n)
	return NativeWorkloadKey{
		AccountID: "acc0123456789abcdefg", ProjectID: "prj0123456789abcdefg", ApplicationID: "iap-0123456789abcdefg",
		SubjectID: "service_account:" + nativeWorkloadTestSVA, ClientID: clientID, SelectedClientID: clientID, Generation: int64(n),
	}
}

func historyRequestBody(t *testing.T, installation, digest string) []byte {
	t.Helper()
	body, err := projectionAuthorityJSON(nativeWorkloadHistoryRequest{
		Version: projectionAuthorityVersion, InstallationID: installation, VaultProfileDigest: digest,
		AttemptID: "190208ba-3877-448b-a182-258cbe522263",
	})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

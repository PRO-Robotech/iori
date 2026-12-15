// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func TestProjectProjectionClientRejectsInvalidContinuation(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*projectProjectionReply, projectProjectionPacket)
	}{
		{"repeated cursor", func(reply *projectProjectionReply, request projectProjectionPacket) { reply.Page.Next = request.After }},
		{"malformed cursor", func(reply *projectProjectionReply, _ projectProjectionPacket) {
			reply.Page.Next.EnvironmentID = "invalid"
		}},
		{"short inventory", func(reply *projectProjectionReply, _ projectProjectionPacket) { reply.Page.Next = nil }},
		{"oversized page", func(reply *projectProjectionReply, _ projectProjectionPacket) { reply.Page.Scanned++ }},
		{"other WAL generation", func(reply *projectProjectionReply, _ projectProjectionPacket) { reply.Page.WALGeneration = "1" }},
		{"other request digest", func(reply *projectProjectionReply, _ projectProjectionPacket) {
			reply.RequestDigest = issuerTestDigest("other")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProjectProjectionFixture(t)
			var calls atomic.Int32
			transport := projectProjectionTestTransport(t, f.query, func(request projectProjectionPacket, reply *projectProjectionReply) {
				call := calls.Add(1)
				fillProjectProjectionTestReply(request, reply, 65, int(call-1))
				if call == 3 {
					tc.edit(reply, request)
				}
			})
			client, err := NewProjectProjectionClient(transport)
			if err != nil {
				t.Fatal(err)
			}
			got, err := client.ReadProjectEnvironments(t.Context(), f.query)
			if got != nil || err != vaultkv.ErrUnavailable || calls.Load() != 3 {
				t.Fatalf("client accepted malformed traversal: %+v, %v after %d calls", got, err, calls.Load())
			}
		})
	}
}

func TestProjectProjectionClientTraversesOver128Pages(t *testing.T) {
	const pages = 130
	const count = (pages-1)*store.MaxVaultProjectionEnvironmentPage + 1
	f := newProjectProjectionFixture(t)
	var calls atomic.Int32
	transport := projectProjectionTestTransport(t, f.query, func(request projectProjectionPacket, reply *projectProjectionReply) {
		pageNumber := int(calls.Add(1) - 1)
		if !request.EpochOnly && (request.WALGeneration != testProjectWALGeneration ||
			(pageNumber == 1 && request.After != nil) ||
			(pageNumber > 1 && (request.After == nil || *request.After != projectTestCursor(pageNumber-1)))) {
			t.Error("client sent an unexpected epoch or continuation")
		}
		fillProjectProjectionTestReply(request, reply, count, pageNumber)
	})
	client, err := NewProjectProjectionClient(transport)
	if err != nil {
		t.Fatal(err)
	}
	got, err := client.ReadProjectEnvironments(t.Context(), f.query)
	if got == nil || len(got) != 0 || err != nil || calls.Load() != pages+2 {
		t.Fatalf("client stopped at %d requests with %d rows and %v", calls.Load(), len(got), err)
	}
}

const testProjectWALGeneration = "18446744073709551615"

func projectTestCursor(page int) projectProjectionCursor {
	return projectProjectionCursor{ApplicationID: "iap-0123456789abcdefg",
		EnvironmentID: fmt.Sprintf("ien-%017d", page*store.MaxVaultProjectionEnvironmentPage)}
}

func fillProjectProjectionTestReply(request projectProjectionPacket, reply *projectProjectionReply, count, pageNumber int) {
	if request.EpochOnly {
		reply.Epoch = &projectProjectionEpoch{WALGeneration: testProjectWALGeneration, Count: int64(count), Digest: issuerTestDigest("project epoch")}
		return
	}
	remaining := count - (pageNumber-1)*store.MaxVaultProjectionEnvironmentPage
	reply.Page = &projectProjectionPage{WALGeneration: testProjectWALGeneration, Scanned: min(remaining, store.MaxVaultProjectionEnvironmentPage),
		Environments: []ProjectProjectionEnvironment{}}
	if remaining > store.MaxVaultProjectionEnvironmentPage {
		cursor := projectTestCursor(pageNumber)
		reply.Page.Next = &cursor
	}
}

func projectProjectionTestTransport(t *testing.T, input ProjectProjectionRequest,
	fill func(projectProjectionPacket, *projectProjectionReply),
) ownerhttp.Config {
	t.Helper()
	var mu sync.Mutex
	attempts := make(map[string]struct{})
	return roleOwnerTestTLSClient(t, projectReconcilerURI, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		raw, err := io.ReadAll(r.Body)
		var request projectProjectionPacket
		if err != nil || r.URL.Path != ProjectProjectionPath || !jwsv1.DecodeCanonical(raw, &request) || !request.valid() ||
			request.Scope != input.Scope || request.InstallationID != input.InstallationID || request.ProfileDigest != input.ProfileDigest {
			t.Error("invalid Project inventory packet")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if _, reused := attempts[request.AttemptID]; reused {
			t.Error("Project inventory challenge was reused")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		attempts[request.AttemptID] = struct{}{}
		reply := projectProjectionReply{Version: request.Version, AttemptID: request.AttemptID, RequestDigest: taggedSHA256(raw)}
		fill(request, &reply)
		body, err := projectionAuthorityJSON(reply)
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	})
}

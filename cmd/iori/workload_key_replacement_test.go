//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

func TestWorkloadIdentityReplacesOnlyRolledBackKeyOnceAcrossRestarts(t *testing.T) {
	for _, scenario := range []string{"confirmed", "terminal POST", "unconfirmed POST", "other abort", "lost reply", "lost poll", "denied", "second abort"} {
		t.Run(scenario, func(t *testing.T) {
			mux := http.NewServeMux()
			server := httptest.NewTLSServer(mux)
			defer server.Close()
			journal, actor, f, driver := readyIdentityEnrollmentAt(t, server.URL)
			defer func() { _ = journal.Close() }()
			driver.client = adminWorkloadTestClient(t, server, protectedFixtureDir(t), func(context.Context) (ioriclient.Credential, error) {
				return ioriclient.Credential{SubjectID: actor.SubjectID, ClientID: "registration-cli", Bearer: "fixture.user.credential"}, nil
			})
			keyOp, clientID := ids.NewID("iop"), ids.NewID("soc")
			var creates, posts, originalPolls, newPolls atomic.Int32
			installKeyReplacementFixture(t, mux, f, scenario, keyOp, clientID, journal, &creates, &posts, &originalPolls, &newPolls)
			_, firstErr := driver.register(t.Context(), journal, actor.SubjectID)
			if (firstErr == nil) != (scenario == "confirmed" || scenario == "terminal POST") {
				t.Fatalf("unexpected first submission result: %v", firstErr)
			}
			path := journal.Path()
			if err := journal.Close(); err != nil {
				t.Fatal(err)
			}
			var err error
			journal, err = cliintent.Open(t.Context(), path)
			if err != nil {
				t.Fatal(err)
			}
			_, err = driver.register(t.Context(), journal, actor.SubjectID)
			saved := journal.Record().NativeRegistration.WorkloadIdentity
			wantPosts := int32(2)
			switch scenario {
			case "unconfirmed POST", "other abort":
				wantPosts = 1
				if err == nil || saved.KeyOperationID != f.keyOperation || saved.ClientID != f.clientID || saved.AbortedKeyOperationID != "" {
					t.Fatal("a refusal without a verified rollback replaced the key")
				}
			case "lost reply":
				if !errors.Is(err, ioriclient.ErrAmbiguous) || saved.KeyOperationID != "" || saved.KeyIntentDigest == "" {
					t.Fatal("lost replacement reply did not remain ambiguous")
				}
			case "second abort":
				if err == nil || saved.ExpiresAt != "" || saved.KeyOperationID != keyOp {
					t.Fatal("a second rollback did not stop at its saved operation")
				}
			default:
				if scenario == "denied" {
					wantPosts = 3
				}
				if err != nil || saved.KeyOperationID != keyOp || saved.ClientID != clientID || saved.ExpiresAt != f.expiresAt.Format(time.RFC3339Nano) {
					t.Fatalf("did not finish the replacement: %v", err)
				}
			}
			if creates.Load() != 1 || posts.Load() != wantPosts || saved.AccountOperationID != f.saOperation || saved.ServiceAccountID != f.sva {
				t.Fatalf("unexpected account or key submissions: accounts %d keys %d", creates.Load(), posts.Load())
			}
			if wantPosts > 1 && (saved.AbortedKeyOperationID != f.keyOperation || saved.AbortedClientID != f.clientID) {
				t.Fatal("missing history for the rolled back key")
			}
		})
	}
}

func installKeyReplacementFixture(t *testing.T, mux *http.ServeMux, f *workloadIdentityFixture, scenario, keyOp, clientID string,
	journal *cliintent.Journal, creates, posts, originalPolls, newPolls *atomic.Int32,
) {
	t.Helper()
	const rolledBack = "conflicting concurrent change, the operation was not applied; submit a new request"
	user := strings.TrimPrefix(f.subject, "user:")
	data := func(message proto.Message) []byte {
		b, err := protojson.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	pack := func(message proto.Message) *anypb.Any {
		v, err := anypb.New(message)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	operationJSON := func(id string, metadata, result proto.Message, refusal string) []byte {
		op := &operation.Operation{Id: id, PrincipalType: "user", PrincipalId: user, CreatedBy: user, Metadata: pack(metadata)}
		if result != nil {
			op.Done = true
			op.Result = &operation.Operation_Response{Response: pack(result)}
		} else if refusal != "" {
			op.Done = true
			op.Result = &operation.Operation_Error{Error: &statuspb.Status{Code: int32(codes.Aborted), Message: refusal}}
		}
		return data(op)
	}
	reservation := journal.Record().Receipt.OperationID
	labels := map[string]string{ioriclient.WorkloadReservationLabel: reservation}
	account := &iamv1.ServiceAccount{Id: f.sva, AccountId: f.account, Name: "iori-" + f.app, Enabled: true, Labels: labels}
	sa := operationJSON(f.saOperation, &iamv1.CreateServiceAccountMetadata{AccountId: f.account, ServiceAccountId: f.sva}, account, "")
	saData := data(account)
	orig := &iamv1.IssueSAKeyMetadata{KeyId: f.clientID, AccountId: f.account, ServiceAccountId: f.sva}
	replacement := &iamv1.IssueSAKeyMetadata{KeyId: clientID, AccountId: f.account, ServiceAccountId: f.sva}
	oldPost := operationJSON(f.keyOperation, orig, nil, "")
	oldPoll := operationJSON(f.keyOperation, orig, nil, rolledBack)
	if scenario == "terminal POST" || scenario == "unconfirmed POST" {
		oldPost = oldPoll
	}
	if scenario == "other abort" {
		oldPoll = operationJSON(f.keyOperation, orig, nil, "conflicting concurrent change, retry the request")
	}
	newPost := operationJSON(keyOp, replacement, nil, "")
	newPoll := operationJSON(keyOp, replacement, &iamv1.IssueSAKeyResponse{
		Key: &iamv1.ServiceAccountOAuthClient{Id: clientID, SvaId: f.sva, Name: f.app, CreatedByUserId: user, Labels: labels,
			CredentialKind: iamv1.CredentialKind_CREDENTIAL_KIND_FEDERATED,
			CreatedAt:      timestamppb.New(f.expiresAt.Add(-time.Hour)), ExpiresAt: timestamppb.New(f.expiresAt)},
		KeyId: clientID, ClientId: clientID, Audiences: []string{"urn:iori:test:workload"},
	}, "")
	if scenario == "second abort" {
		newPoll = operationJSON(keyOp, replacement, nil, rolledBack)
	}
	send := func(w http.ResponseWriter, b []byte) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(b)
	}
	mux.HandleFunc("POST /iam/v1/serviceAccounts", func(w http.ResponseWriter, r *http.Request) { creates.Add(1); send(w, sa) })
	mux.HandleFunc("GET /operations/"+f.saOperation, func(w http.ResponseWriter, r *http.Request) { send(w, sa) })
	mux.HandleFunc("GET /iam/v1/serviceAccounts/"+f.sva, func(w http.ResponseWriter, r *http.Request) { send(w, saData) })
	mux.HandleFunc("GET /operations/"+f.keyOperation, func(w http.ResponseWriter, r *http.Request) {
		originalPolls.Add(1)
		if scenario == "unconfirmed POST" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		send(w, oldPoll)
	})
	mux.HandleFunc("GET /operations/"+keyOp, func(w http.ResponseWriter, r *http.Request) {
		if newPolls.Add(1) == 1 && scenario == "lost poll" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		send(w, newPoll)
	})
	var firstRequest atomic.Pointer[iamv1.IssueSAKeyRequest]
	mux.HandleFunc("POST /iam/v1/serviceAccounts/"+f.sva+"/keys", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		request := new(iamv1.IssueSAKeyRequest)
		if err != nil || protojson.Unmarshal(body, request) != nil || request.GetCredentialKind() != iamv1.CredentialKind_CREDENTIAL_KIND_FEDERATED ||
			request.GetLabels()[ioriclient.WorkloadReservationLabel] != reservation {
			t.Error("invalid key request")
		}
		n := posts.Add(1)
		if n == 1 {
			firstRequest.Store(request)
			send(w, oldPost)
			return
		}
		if originalPolls.Load() == 0 || !proto.Equal(firstRequest.Load(), request) {
			t.Error("replacement without confirmation or with changed intent")
		}
		if n == 2 {
			p := journal.Record().NativeRegistration.WorkloadIdentity
			if p.AbortedKeyOperationID != f.keyOperation || p.AbortedClientID != f.clientID || p.KeyOperationID != "" || p.ClientID != "" || p.KeyIntentDigest == "" {
				t.Error("replacement was sent without durable intent and prior coordinates")
			}
			if scenario == "lost reply" {
				panic(http.ErrAbortHandler)
			}
			if scenario == "denied" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
		}
		send(w, newPost)
	})
}

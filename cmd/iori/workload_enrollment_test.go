//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/wirejson"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestWorkloadEnrollmentResumesNativeJournalAndLostIoriReply(t *testing.T) {
	ctx := t.Context()
	journal, actor, native, driver := readyIdentityEnrollment(t)
	if _, err := driver.register(ctx, journal, actor.SubjectID); err != nil {
		t.Fatal(err)
	}
	saved := journal.Record()
	target := saved.Receipt.ReservationTarget
	path := journal.Path()
	key, err := saved.WorkloadEnrollmentKey()
	if err != nil {
		t.Fatal(err)
	}
	appKey, err := saved.NativeRegistrationKey(cliintent.NativeApplication)
	if err != nil || key == appKey || key == saved.IdempotencyKey {
		t.Fatalf("enrollment key must be separate from existing mutations: %v", err)
	}
	reopen := func() {
		t.Helper()
		if err := journal.Close(); err != nil {
			t.Fatal(err)
		}
		journal, err = cliintent.Open(ctx, path)
		if err != nil {
			t.Fatal(err)
		}
	}
	reopen()
	t.Cleanup(func() { _ = journal.Close() })

	const primaryBearer = "fixture.primary.token"
	const registrationBearer = "fixture.registration.token"
	at := timestamppb.New(time.Now().UTC().Truncate(time.Second))
	enrollmentID := ids.NewID("ior")
	envID := saved.NativeRegistration.Environment.OperationID
	confirmed := workloadTestOperation(t, envID, actor.SubjectID, at, &ioriv1.RegistrationReceipt{
		CommittedAt: at, Result: "already_confirmed", Address: &ioriv1.RegistrationAddress{
			AccountId: target.AccountID, ProjectId: target.ProjectID, ApplicationId: target.ApplicationID,
			EnvironmentId: proto.String(target.EnvironmentID),
		},
	})
	enrolled := workloadTestOperation(t, enrollmentID, actor.SubjectID, at, &ioriv1.WorkloadEnrollmentReceipt{
		CommittedAt: at, Result: "enrolled", Application: &ioriv1.ApplicationAddress{
			AccountId: target.AccountID, ProjectId: target.ProjectID, ApplicationId: target.ApplicationID,
		},
	})
	invalid := proto.CloneOf(enrolled)
	invalid.Metadata = invalid.GetResponse()
	var attempts atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Values("Authorization"); len(got) != 1 || got[0] != "Bearer "+primaryBearer {
			t.Error("request lacks the original Iori credential")
		}
		w.Header().Set("Content-Type", "application/json")
		registrationHeaders := r.Header.Values(wirejson.RegistrationAuthorizationHeader)
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/iori/v1/environments/"+target.EnvironmentID+":confirmRegistration":
			if len(registrationHeaders) != 0 {
				t.Error("confirmation received an unrelated registration credential")
			}
			_, _ = w.Write(workloadTestWireOperation(t, confirmed))
		case r.Method == http.MethodPost && r.URL.Path == "/iori/v1/applications/"+target.ApplicationID+":enrollWorkloadIdentity":
			if len(registrationHeaders) != 1 || registrationHeaders[0] != "Bearer "+registrationBearer {
				t.Error("enrollment lacks the one original registration credential")
			}
			if keys := r.Header.Values("Idempotency-Key"); len(keys) != 1 || keys[0] != key {
				t.Error("enrollment retry changed its Iori idempotency key")
			}
			raw, err := io.ReadAll(r.Body)
			var payload map[string]string
			if err != nil || json.Unmarshal(raw, &payload) != nil || len(payload) != 6 ||
				payload["clusterId"] != "site" || payload["serviceAccountId"] != native.sva ||
				payload["serviceAccountOperationId"] != native.saOperation ||
				payload["clientId"] != native.clientID || payload["kanameOperationId"] != native.keyOperation ||
				payload["expiresAt"] != native.expiresAt.Format(time.RFC3339Nano) {
				t.Error("enrollment changed its stored native issuance or sent an unexpected field")
			}
			switch attempts.Add(1) {
			case 1:
				conn, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				_ = conn.Close()
			case 2:
				_, _ = w.Write(workloadTestWireOperation(t, invalid))
			case 3:
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, `{"code":14,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"iori.kacho.cloud","reason":"DEPENDENCY_UNAVAILABLE","metadata":{"retryable":"true","nextAction":"retry_same_request"}}]}`)
			default:
				_, _ = w.Write(workloadTestWireOperation(t, enrolled))
			}
		case r.Method == http.MethodGet && r.URL.Path == "/operations/"+enrollmentID:
			if len(registrationHeaders) != 0 {
				t.Error("operation read received an unrelated registration credential")
			}
			_, _ = w.Write(workloadTestWireOperation(t, enrolled))
		default:
			t.Error("unexpected workload enrollment request shape")
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client, err := ioriclient.New(ioriclient.Config{
		Origin: server.URL, Roots: roots,
		Credentials: func(context.Context) (ioriclient.Credential, error) {
			return ioriclient.Credential{Bearer: primaryBearer, SubjectID: actor.SubjectID, ClientID: actor.ClientID}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	session := profileSession{actor: actor, client: client, nativeRegistration: &nativeRegistrationDriver{
		workloadIdentity: driver,
		registrationCredentials: func(context.Context) (ioriclient.Credential, error) {
			return ioriclient.Credential{
				Bearer: registrationBearer, SubjectID: actor.SubjectID, ClientID: saved.NativeRegistration.Pin.ClientID,
			}, nil
		},
	}}

	for attempt, want := range []string{
		"Iori registration stage=workload phase=enroll-transport http=0 retry=true\n",
		"Iori registration stage=workload phase=enroll-response http=200 retry=false\n",
		"Iori registration stage=workload phase=enroll-response http=503 retry=true\n",
	} {
		result, err := finishReservation(ctx, session, journal, mutationResult{}, nil)
		if err == nil || result.operation != nil || (attempt < 2 && !errors.Is(err, ioriclient.ErrAmbiguous)) {
			t.Fatalf("partial registration was misreported on attempt %d: %v", attempt+1, err)
		}
		var diagnostic bytes.Buffer
		reportNativeRegistrationFailure(&diagnostic, result.meta, err)
		if diagnostic.String() != want {
			t.Fatalf("unsafe or inaccurate recovery instructions: %q", diagnostic.String())
		}
		if progress := journal.Record().NativeRegistration.WorkloadIdentity; progress.EnrollmentOperationID != "" {
			t.Fatalf("saved an unverified Iori operation: %+v", progress)
		}
		reopen()
	}

	for range 2 {
		result, err := finishReservation(ctx, session, journal, mutationResult{}, nil)
		if err != nil || result.operation.GetId() != envID {
			t.Fatalf("completed enrollment lost the reservation's final confirmation: %v", err)
		}
		reopen()
	}
	if attempts.Load() != 4 || native.accounts != 1 || native.keys != 1 || native.keyPolls != 1 {
		t.Fatalf("resumption repeated work: enrollment %d account %d key %d key poll %d", attempts.Load(), native.accounts, native.keys, native.keyPolls)
	}
	if progress := journal.Record().NativeRegistration.WorkloadIdentity; progress.EnrollmentOperationID != enrollmentID {
		t.Fatalf("missing durable Iori enrollment operation: %+v", progress)
	}
	raw, err := os.ReadFile(path)
	if err != nil || bytes.Contains(raw, []byte(primaryBearer)) || bytes.Contains(raw, []byte(registrationBearer)) {
		t.Fatal("enrollment journal is unreadable or contains credentials")
	}
	op, _, err := client.GetOperation(ctx, enrollmentID)
	if err != nil || op.GetDescription() != "Enroll workload identity" {
		t.Fatalf("ordinary operation read could not verify enrollment receipt: %v", err)
	}
}

func workloadTestOperation(t *testing.T, id, subject string, at *timestamppb.Timestamp, receipt proto.Message) *operation.Operation {
	t.Helper()
	response, err := anypb.New(receipt)
	if err != nil {
		t.Fatal(err)
	}
	user := subject[len("user:"):]
	return &operation.Operation{
		Id: id, Done: true, PrincipalType: "user", PrincipalId: user, CreatedBy: user,
		CreatedAt: at, ModifiedAt: at, Result: &operation.Operation_Response{Response: response},
	}
}

func workloadTestWireOperation(t *testing.T, op *operation.Operation) []byte {
	t.Helper()
	raw, err := protojson.Marshal(op)
	if err != nil {
		t.Error(err)
	}
	return raw
}

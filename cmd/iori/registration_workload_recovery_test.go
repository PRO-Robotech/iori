// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/wirejson"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestRegistrationWorkloadClaimsRecoverUnknownKanameReplies(t *testing.T) {
	for _, tc := range []struct {
		name                                                                                  string
		first, second, missingAccount, lostKey, reject, swapAccount, grantOnRead, wrongTicket bool
		accounts, keys, polls                                                                 int
	}{
		{name: "both grants", first: true, second: true, accounts: 1, keys: 1, polls: 1},
		{name: "known receipt must not change", first: true, second: true, wrongTicket: true, reject: true, accounts: 1},
		{name: "lost account reply", first: true, second: true, missingAccount: true, keys: 1, polls: 1},
		{name: "new journal sees account only", second: true, keys: 1, polls: 1},
		{name: "new journal sees both operations", polls: 1},
		{name: "lost key reply", first: true, second: true, lostKey: true, polls: 1},
		{name: "account switched during observation", swapAccount: true, reject: true},
		{name: "observed issuance cannot authorize a write", grantOnRead: true, reject: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			server := httptest.NewTLSServer(mux)
			defer server.Close()
			const origin = "https://kaname.example"
			recovery := &registrationRecoveryProfile{api: server.URL, portal: "https://console.example", audience: "iori-fixture", primaryClient: "iori-cli",
				kaname: origin, registrationPortal: "https://register.example", registrationClient: "registration-cli"}
			journal, actor, f, driver := readyIdentityWithProfile(t, origin, recovery)
			r := journal.Record()
			address := r.Receipt.ReservationTarget.Address()
			ca := filepath.Join(protectedFixtureDir(t), "ca.pem")
			writeFixture(t, ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
			credentials := func(client, bearer string) ioriclient.CredentialProvider {
				return func(context.Context) (ioriclient.Credential, error) {
					return ioriclient.Credential{SubjectID: actor.SubjectID, ClientID: client, Bearer: bearer}, nil
				}
			}
			client, err := ioriclient.New(ioriclient.Config{Origin: server.URL, CAFile: ca, Credentials: credentials(actor.ClientID, "primary-token")})
			if err != nil {
				t.Fatal(err)
			}
			defer client.CloseIdleConnections()
			session := profileSession{client: client, actor: actor, nativeRegistration: &nativeRegistrationDriver{
				pin: r.NativeRegistration.Pin, recoveryProfile: recovery, workloadIdentity: driver,
				registrationCredentials: credentials("registration-cli", "registration.fixture.jwt"),
				verifyWorkloadIdentity: func(context.Context, ioriclient.NativeWorkloadEnrollment, string) error {
					t.Fatal("no final enrollment expected")
					return nil
				},
			}}
			if tc.missingAccount || tc.lostKey {
				p := cliintent.WorkloadIdentityProgress{AccountStarted: true}
				if tc.lostKey {
					p.AccountOperationID, p.ServiceAccountID, p.AccountConfirmed = f.saOperation, f.sva, true
					p.KeyIntentDigest, err = ioriclient.PrepareWorkloadFederation(driver.federationInput(r, p))
					if err != nil {
						t.Fatal(err)
					}
				}
				if err := journal.SaveWorkloadIdentity(p); err != nil {
					t.Fatal(err)
				}
			}
			var observations atomic.Int32
			mux.HandleFunc("GET /iori/v1/applications/"+f.app, func(w http.ResponseWriter, req *http.Request) {
				if req.URL.RawQuery != "currentWorkloadEnrollment=true" || req.Header.Get(wirejson.RegistrationAuthorizationHeader) != "" {
					t.Error("wrong current enrollment request")
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusNotFound)
				fmt.Fprint(w, `{"code":5,"message":"no current enrollment","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"iori.kacho.cloud","reason":"TARGET_NOT_FOUND"}]}`)
			})
			encoded, err := protojson.Marshal(address)
			if err != nil {
				t.Fatal(err)
			}
			mux.HandleFunc("POST /iori/v1/reservations/"+r.Receipt.OperationID+":recoverRegistration", func(w http.ResponseWriter, req *http.Request) {
				var input struct {
					Step      string `json:"workloadStep"`
					Claim     bool   `json:"claimWorkload"`
					Profile   string `json:"recoveryProfile"`
					Account   string `json:"serviceAccountId"`
					Operation string `json:"serviceAccountOperationId"`
				}
				if json.NewDecoder(req.Body).Decode(&input) != nil || !input.Claim || input.Profile != r.Reservation.RecoveryProfile ||
					req.Header.Get(wirejson.RegistrationAuthorizationHeader) != "Bearer registration.fixture.jwt" || req.Header.Get("Idempotency-Key") != r.IdempotencyKey {
					t.Error("claim did not retain the original registration context")
				}
				w.Header().Set("Content-Type", "application/json")
				app, env := r.NativeRegistration.Application, r.NativeRegistration.Environment
				fmt.Fprintf(w, `{"address":%s,"application":{"operationId":%q,"kanameSourceVersion":%q},"environment":{"operationId":%q,"kanameSourceVersion":%q}`, encoded, app.OperationID, app.Version, env.OperationID, env.Version)
				proof := &ioriv1.RegistrationWorkloadObservation{ServiceAccountId: f.sva, ServiceAccountOperationId: f.saOperation}
				var granted bool
				switch input.Step {
				case "":
					fmt.Fprintf(w, `,"workloadClaimed":%t}`, tc.first)
					return
				case "federation":
					known := tc.first && !tc.missingAccount
					if (known && (input.Account != f.sva || input.Operation != f.saOperation)) || (!known && (input.Account != "" || input.Operation != "")) {
						t.Error("unexpected account filter")
					}
					granted = tc.second
					if tc.wrongTicket {
						proof.ServiceAccountOperationId = ids.NewID("iop")
					}
				case "issuance":
					observations.Add(1)
					granted = tc.grantOnRead
					proof.ClientId, proof.KanameOperationId = proto.String(f.clientID), proto.String(f.keyOperation)
					if tc.swapAccount {
						proof.ServiceAccountId = ids.NewID("sva")
					}
				default:
					t.Error("unknown workload step")
					return
				}
				encodedProof, err := protojson.Marshal(proof)
				if err != nil {
					t.Error(err)
					return
				}
				fmt.Fprintf(w, `,"workloadClaimed":%t,"workloadObservation":%s}`, granted, encodedProof)
			})
			done, _, err := registrationWorkloadClaim(t.Context(), session, journal)
			if done || (err != nil) != tc.reject {
				t.Fatalf("claim done=%t, error=%v", done, err)
			}
			if err == nil {
				for range 2 {
					if _, err := driver.register(t.Context(), journal, actor.SubjectID); err != nil {
						t.Fatal(err)
					}
				}
				if journal.Record().NativeRegistration.WorkloadIdentity.ExpiresAt == "" {
					t.Fatal("receipt was not persisted")
				}
			}
			if f.accounts != tc.accounts || f.keys != tc.keys || f.keyPolls != tc.polls ||
				(observations.Load() == 1) != (tc.lostKey || !tc.second) {
				t.Fatalf("account writes %d, key writes %d, polls %d, observations %d", f.accounts, f.keys, f.keyPolls, observations.Load())
			}
		})
	}
}

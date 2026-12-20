// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/wirejson"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestResumeRegistrationOperationArguments(t *testing.T) {
	op := ids.NewID("ior")
	cmd, err := parseCommand([]string{"resume", "--operation", op})
	if err != nil || cmd.operationID != op {
		t.Fatalf("reservation ID was not accepted: %v", err)
	}
	for _, args := range [][]string{
		{"--operation", ids.NewID("iop")},
		{"--operation=", "--intent-file", "intent"},
		{"--operation", op, "--intent-file", "intent"},
		{"--operation", op, "--wait"},
		{"--operation", op, "--timeout", "1s"},
	} {
		if _, err := parseCommand(append([]string{"resume"}, args...)); err == nil {
			t.Fatalf("unexpected acceptance of %v", args)
		}
	}
}

func TestRegistrationResumesInNewConsoleFromOriginalReceipt(t *testing.T) {
	for _, tc := range []struct {
		name                                   string
		appConfirmed, envConfirmed, claimTaken bool
		changedClient, changedOrigin           bool
		environmentOnly, enrollmentFound       bool
		claimFalse, unexpectedReadClaim        bool
		wantWrites                             int32
	}{
		{name: "after reservation", wantWrites: 2},
		{name: "additional Environment reservation", environmentOnly: true, wantWrites: 1},
		{name: "after App confirmation", appConfirmed: true, wantWrites: 1},
		{name: "after Env confirmation", appConfirmed: true, envConfirmed: true},
		{name: "omitted workload claim result", appConfirmed: true, envConfirmed: true, claimTaken: true},
		{name: "explicit workload claim denial", appConfirmed: true, envConfirmed: true, claimTaken: true, claimFalse: true},
		{name: "read unexpectedly includes a claim decision", appConfirmed: true, envConfirmed: true, unexpectedReadClaim: true},
		{name: "enrollment already committed", appConfirmed: true, envConfirmed: true, claimTaken: true, enrollmentFound: true},
		{name: "other registration OAuth client", changedClient: true},
		{name: "other portal origin", changedOrigin: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := protectedFixtureDir(t)
			reservationID, appID, envID := ids.NewID("ior"), ids.NewID("ior"), ids.NewID("ior")
			account, project, enrollmentID := ids.NewID("acc"), ids.NewID("prj"), ids.NewID("ior")
			user := ids.NewID("usr")
			subject := "user:" + user
			coordinates := strings.NewReplacer(`"accountId":"account"`, `"accountId":"`+account+`"`,
				reservationProject, project, "fixture-user", user)
			address := fmt.Sprintf(`{"accountId":%q,"projectId":%q,"applicationId":%q,"environmentId":%q}`, account, project, reservationApp, reservationEnv)
			const stamp = "2026-11-28T00:00:10.123456Z"
			const cluster, audience = "test-cluster", "urn:test:workload"
			const registrationBearer = "registration.fixture.jwt"
			var confirmations, reads, enrollmentReads atomic.Int32
			enrolled := &ioriv1.WorkloadEnrollment{
				ClusterId: cluster, Audience: audience, OperationId: enrollmentID, ServiceAccountId: ids.NewID("sva"),
				ClientId: ids.NewID("soc"), KanameOperationId: ids.NewID("iop"), ServiceAccountOperationId: ids.NewID("iop"),
				ExpiresAt: timestamppb.New(time.Now().Add(time.Hour).UTC().Truncate(time.Microsecond)),
			}
			app := &ioriv1.ApplicationAddress{AccountId: account, ProjectId: project, ApplicationId: reservationApp}
			created := timestamppb.New(time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC))
			appBody, err := protojson.Marshal(&ioriv1.Application{
				Id: reservationApp, AccountId: account, ProjectId: project, Name: "web", Registration: "confirmed",
				CreatedAt: created, WorkloadEnrollment: enrolled,
			})
			if err != nil {
				t.Fatal(err)
			}
			enrollmentReceipt := workloadTestWireOperation(t, workloadTestOperation(t, enrollmentID, subject, created,
				&ioriv1.WorkloadEnrollmentReceipt{Application: app, CommittedAt: created, Result: "enrolled"}))
			var recoveryProfile string
			var knownClaim atomic.Bool
			kind := "app"
			if tc.environmentOnly {
				kind = "env"
			}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer primary-token" {
					t.Error("request changed the primary credential")
				}
				w.Header().Set("Content-Type", "application/json")
				uri := r.Method + " " + r.URL.RequestURI()
				registrationHeader := r.Header.Get(wirejson.RegistrationAuthorizationHeader)
				recoveryURI := "POST /iori/v1/reservations/" + reservationID + ":recoverRegistration"
				if uri != recoveryURI && registrationHeader != "" {
					t.Error("registration credential reached an unrelated path")
				}
				switch uri {
				case "GET /operations/" + reservationID:
					wire := strings.Replace(reservationOperation(kind, reservationID, reservationProject, reservationApp, "fixture-user"),
						`"response":{`, `"response":{"recoveryProfile":"`+recoveryProfile+`",`, 1)
					fmt.Fprint(w, coordinates.Replace(wire))
				case recoveryURI:
					var body struct {
						RecoveryProfile string            `json:"recoveryProfile"`
						ClaimWorkload   bool              `json:"claimWorkload"`
						Profile         map[string]string `json:"claimProfile"`
					}
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.RecoveryProfile != recoveryProfile {
						t.Errorf("unexpected recovery body: %+v, %v", body, err)
					}
					reads.Add(1)
					fmt.Fprintf(w, `{"address":%s`, address)
					if tc.appConfirmed {
						fmt.Fprintf(w, `,"application":{"operationId":%q,"kanameSourceVersion":%q}`, appID, stamp)
					}
					if tc.envConfirmed {
						fmt.Fprintf(w, `,"environment":{"operationId":%q,"kanameSourceVersion":%q}`, envID, stamp)
					}
					if body.ClaimWorkload {
						if r.Header.Get("Idempotency-Key") == "" || !tc.claimTaken || registrationHeader != "Bearer "+registrationBearer ||
							len(body.Profile) != 4 || body.Profile["apiOrigin"] != "https://"+r.Host ||
							body.Profile["primaryPortalOrigin"] != "https://console.invalid" || body.Profile["registrationPortalOrigin"] != "https://register.invalid" ||
							body.Profile["workloadTrustDigest"] != "sha256:"+strings.Repeat("0", 64) {
							t.Error("workload claim was sent without its original profile or credential")
						}
						knownClaim.Store(true)
					} else if registrationHeader != "" || r.Header.Get("Idempotency-Key") != "" || body.Profile != nil {
						t.Error("read sent claim-only credentials or profile")
					}
					if (body.ClaimWorkload && tc.claimFalse) || (!body.ClaimWorkload && tc.unexpectedReadClaim) {
						fmt.Fprint(w, `,"workloadClaimed":false`)
					}
					fmt.Fprint(w, "}")
				case "GET /iori/v1/applications/" + reservationApp + "?currentWorkloadEnrollment=true",
					"GET /iori/v1/applications/" + reservationApp + "?workloadEnrollmentOperationId=" + enrollmentID:
					if !tc.claimTaken || !knownClaim.Load() {
						t.Error("unexpected attempt to discover a current enrollment")
					}
					enrollmentReads.Add(1)
					if tc.enrollmentFound {
						_, _ = w.Write(appBody)
					} else {
						w.WriteHeader(http.StatusNotFound)
					}
				case "GET /operations/" + enrollmentID:
					_, _ = w.Write(enrollmentReceipt)
				case "POST /iori/v1/applications/" + reservationApp + ":confirmRegistration":
					if tc.environmentOnly || tc.appConfirmed || !strings.HasPrefix(r.Header.Get("Idempotency-Key"), "native-") {
						t.Error("replayed a confirmed Application or lost the idempotency key")
					}
					confirmations.Add(1)
					fmt.Fprint(w, coordinates.Replace(nativeConfirmationOperation(appID, false)))
				case "POST /iori/v1/environments/" + reservationEnv + ":confirmRegistration":
					if tc.envConfirmed || !strings.HasPrefix(r.Header.Get("Idempotency-Key"), "native-") {
						t.Error("replayed a confirmed Environment or lost the idempotency key")
					}
					confirmations.Add(1)
					fmt.Fprint(w, coordinates.Replace(nativeConfirmationOperation(envID, true)))
				case "GET /operations/" + envID:
					fmt.Fprint(w, coordinates.Replace(nativeConfirmationOperation(envID, true)))
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			t.Cleanup(server.Close)
			ca := filepath.Join(dir, "ca.pem")
			writeFixture(t, ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
			const primary, kaname, secondary = "fixture-cli", "https://kaname.invalid", "kaname-fixture-cli"
			client, err := ioriclient.New(ioriclient.Config{
				Origin: server.URL, CAFile: ca, Credentials: func(context.Context) (ioriclient.Credential, error) {
					return ioriclient.Credential{Bearer: "primary-token", SubjectID: subject, ClientID: primary}, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			session := profileSession{client: client, actor: cliintent.Actor{SubjectID: subject, ClientID: primary}}
			t.Cleanup(session.client.CloseIdleConnections)
			var registrations int32
			session.nativeRegistration = &nativeRegistrationDriver{
				pin: cliintent.NativeRegistrationPin{Origin: kaname, ClientID: secondary},
				recoveryProfile: &registrationRecoveryProfile{
					api: session.client.Origin(), portal: "https://console.invalid", audience: "iori-fixture", primaryClient: primary,
					kaname: kaname, registrationPortal: "https://register.invalid", registrationClient: secondary,
				},
				registrationCredentials: func(context.Context) (ioriclient.Credential, error) {
					client := secondary
					if tc.changedClient {
						client = "other-registration-client"
					}
					return ioriclient.Credential{Bearer: registrationBearer, SubjectID: subject, ClientID: client}, nil
				},
				registerChild: func(_ context.Context, _ ioriclient.NativeRegistrationWrite, subject string) (time.Time, ioriclient.ResponseMeta, error) {
					if subject != session.actor.SubjectID {
						t.Error("changed the original subject")
					}
					registrations++
					version, _ := time.Parse(time.RFC3339Nano, stamp)
					return version, ioriclient.ResponseMeta{}, nil
				},
			}
			if tc.claimTaken {
				// A wrong fall-through into federation would panic on its missing client.
				session.nativeRegistration.workloadIdentity = &workloadIdentityRegistration{workloadIdentityTrust: workloadIdentityTrust{
					clusterID: cluster, trustDigest: "sha256:" + strings.Repeat("0", 64),
					trust: ioriclient.WorkloadFederationInput{VaultAudience: audience},
				}}
				session.nativeRegistration.verifyWorkloadIdentity = func(_ context.Context, verified ioriclient.NativeWorkloadEnrollment, accountOp string) error {
					if !tc.enrollmentFound || verified.AccountID != account || verified.ApplicationID != reservationApp ||
						verified.SubjectID != session.actor.SubjectID || verified.ServiceAccountID != enrolled.ServiceAccountId ||
						verified.ClientID != enrolled.ClientId || verified.OperationID != enrolled.KanameOperationId ||
						verified.ServiceAccountOperationID != enrolled.ServiceAccountOperationId || accountOp != enrolled.ServiceAccountOperationId ||
						verified.Audience != audience || !verified.ExpiresAt.Equal(enrolled.ExpiresAt.AsTime()) {
						t.Fatal("recovery selected unrelated Kaname evidence")
					}
					return nil
				}
			}
			recoveryProfile = session.nativeRegistration.recoveryDigest(!tc.environmentOnly)
			if tc.changedOrigin {
				session.nativeRegistration.recoveryProfile.registrationPortal = "https://other-register.invalid"
			}

			ctx := context.WithValue(t.Context(), adminTunnelWorkspaceKey{}, dir)
			result, err := resumeRegistrationOperation(ctx, session, reservationID, io.Discard)
			refused := tc.changedClient || tc.changedOrigin || tc.unexpectedReadClaim || (tc.claimTaken && !tc.enrollmentFound)
			if refused != (err != nil) || (!refused && result.operation.GetId() != envID) ||
				(refused && result.operation != nil) || registrations != tc.wantWrites || confirmations.Load() != tc.wantWrites {
				t.Fatalf("result=%v error=%v, %d registration and %d confirmation writes", result.operation, err, registrations, confirmations.Load())
			}
			if (tc.changedOrigin || tc.changedClient) && reads.Load() != 0 {
				t.Fatal("changed profile reached registration recovery")
			}
			if knownClaim.Load() != tc.claimTaken || (tc.claimTaken && enrollmentReads.Load() == 0) {
				t.Fatal("wrong workload claim behavior")
			}
		})
	}
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	workloadGrantFixtureUser    = "usr00000000000000001"
	workloadGrantFixtureSubject = "user:" + workloadGrantFixtureUser
	workloadGrantFixtureProject = "prj00000000000000001"
	workloadGrantFixtureBinding = "acb00000000000000001"
	workloadGrantFixtureOp      = "iop00000000000000001"
	workloadGrantFixtureSecret  = "ise-00000000000000001"
	workloadGrantFixtureConfig  = "icf-00000000000000001"
)

func TestWorkloadProjectGrantAcceptsOnlyOneTypedVaultTarget(t *testing.T) {
	for _, tc := range []struct {
		name  string
		kind  string
		id    string
		alter func(*KanameProjectGrant)
		ok    bool
	}{
		{name: "Secret", kind: "secret", id: workloadGrantFixtureSecret, ok: true},
		{name: "Config", kind: "config", id: workloadGrantFixtureConfig, ok: true},
		{name: "wrong item type", kind: "config", id: workloadGrantFixtureSecret},
		{name: "Environment", kind: "environment", id: testEnv},
		{name: "other role", kind: "secret", id: workloadGrantFixtureSecret, alter: func(g *KanameProjectGrant) {
			g.RoleID = "rol00000000000000001"
		}},
		{name: "human subject", kind: "secret", id: workloadGrantFixtureSecret, alter: func(g *KanameProjectGrant) {
			g.Subject = &iamv1.Subject{Type: iamv1.SubjectType_SUBJECT_TYPE_USER, Id: workloadGrantFixtureUser}
		}},
		{name: "other target", kind: "secret", id: workloadGrantFixtureSecret, alter: func(g *KanameProjectGrant) {
			g.Targets = append(g.Targets, &iamv1.ResourceRef{Type: "iori.config", Id: workloadGrantFixtureConfig})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			grant := WorkloadProjectGrant(workloadGrantFixtureProject, federationSVA, tc.kind, tc.id)
			if tc.alter != nil {
				tc.alter(&grant)
			}
			request, err := grant.request()
			if !tc.ok {
				if err == nil {
					t.Fatal("accepted a broader or mismatched workload grant")
				}
				return
			}
			if err != nil || request.GetRoleId() != "rol194df6dc521732ed8" || request.GetScopeType() != "iam.project" ||
				request.GetScopeId() != workloadGrantFixtureProject || len(request.GetSubjects()) != 1 ||
				!proto.Equal(request.GetSubjects()[0], grant.Subject) ||
				!proto.Equal(request.GetTarget().GetResources().GetResources()[0], grant.Targets[0]) {
				t.Fatalf("the exact workload target was not preserved: %v", err)
			}
		})
	}
}

const enrollmentUnavailable = `{"code":14,"message":"required dependency is unavailable","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"iori.kacho.cloud","reason":"DEPENDENCY_UNAVAILABLE","metadata":{"retryable":"true","nextAction":"retry_same_request"}}]}`

func TestReadWorkloadEnrollmentConfirmsOriginalReceiptAndCurrentSelection(t *testing.T) {
	for _, tc := range []struct {
		name           string
		mutate         func(*operation.Operation, *ioriv1.Application)
		recoverCurrent bool
		rotated        bool
		retryPath      string
		rejectSubject  bool
		failures       int32
		reply          string
		retryAfter     string
		wantFailure    bool
		reads          int32
	}{
		{name: "confirmed", reads: 2},
		{name: "recover current by Application", recoverCurrent: true, reads: 3},
		{name: "recovery requires original caller", recoverCurrent: true, rejectSubject: true, reads: 0, wantFailure: true},
		{name: "selection changed before confirmation", recoverCurrent: true, rotated: true, reads: 3, wantFailure: true},
		{name: "wrong current receipt owner", recoverCurrent: true, reads: 2, mutate: func(op *operation.Operation, _ *ioriv1.Application) {
			op.PrincipalId, op.CreatedBy = "usr00000000000000002", "usr00000000000000002"
		}},
		{name: "missing account operation", recoverCurrent: true, reads: 1, mutate: func(_ *operation.Operation, app *ioriv1.Application) {
			app.WorkloadEnrollment.ServiceAccountOperationId = ""
		}},
		{name: "same account and issuance operation", reads: 2, mutate: func(_ *operation.Operation, app *ioriv1.Application) {
			app.WorkloadEnrollment.ServiceAccountOperationId = app.WorkloadEnrollment.KanameOperationId
		}},
		{name: "malformed pointer cannot select another path", recoverCurrent: true, reads: 1, mutate: func(_ *operation.Operation, app *ioriv1.Application) {
			app.WorkloadEnrollment.OperationId = testOperation + "/other"
		}},
		{name: "retry operation", retryPath: "/operations/" + testOperation, failures: 1, reads: 3},
		{name: "retry live enrollment", retryPath: applicationListPath + "/" + testApp, failures: 1, reads: 3},
		{name: "bounded unavailable", retryPath: applicationListPath + "/" + testApp, failures: 8, reads: 4, wantFailure: true},
		{name: "long retry after", retryPath: applicationListPath + "/" + testApp, failures: 1, retryAfter: "300", reads: 2, wantFailure: true},
		{name: "unrecognized 503", retryPath: applicationListPath + "/" + testApp, failures: 1, reply: "{}", reads: 2, wantFailure: true},
		{name: "nonretryable 503", retryPath: applicationListPath + "/" + testApp, failures: 1,
			reply: strings.Replace(enrollmentUnavailable, "\"retryable\":\"true\"", "\"retryable\":\"false\"", 1), reads: 2, wantFailure: true},
		{name: "operator action", retryPath: applicationListPath + "/" + testApp, failures: 1,
			reply: strings.Replace(enrollmentUnavailable, "retry_same_request", "contact_operator", 1), reads: 2, wantFailure: true},
		{name: "subject changed before retry", retryPath: applicationListPath + "/" + testApp, failures: 1, rejectSubject: true, reads: 2, wantFailure: true},
		{name: "subject changed before operation", rejectSubject: true, reads: 0, wantFailure: true},
		{name: "foreign receipt principal", reads: 1, mutate: func(op *operation.Operation, _ *ioriv1.Application) {
			op.PrincipalId, op.CreatedBy = "usr00000000000000002", "usr00000000000000002"
		}},
		{name: "wrong project", reads: 2, mutate: func(_ *operation.Operation, app *ioriv1.Application) {
			app.ProjectId = "prj00000000000000002"
		}},
		{name: "wrong enrollment", reads: 2, mutate: func(_ *operation.Operation, app *ioriv1.Application) {
			app.WorkloadEnrollment.OperationId = "ior00000000000000002"
		}},
		{name: "expired federation", reads: 2, mutate: func(_ *operation.Operation, app *ioriv1.Application) {
			app.WorkloadEnrollment.ExpiresAt = timestamppb.New(time.Now().Add(-time.Hour))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now().Truncate(time.Second)
			address := &ioriv1.ApplicationAddress{AccountId: federationAccount, ProjectId: workloadGrantFixtureProject, ApplicationId: testApp}
			at := timestamppb.New(now.Add(-time.Minute))
			op := workloadGrantTestOperation(t, testOperation, nil, &ioriv1.WorkloadEnrollmentReceipt{
				CommittedAt: at, Application: address, Result: "enrolled",
			})
			op.CreatedAt, op.ModifiedAt = at, at
			app := &ioriv1.Application{Id: testApp, AccountId: federationAccount, ProjectId: workloadGrantFixtureProject,
				Name: "workload", Registration: "confirmed", CreatedAt: at, WorkloadEnrollment: &ioriv1.WorkloadEnrollment{
					ServiceAccountOperationId: workloadGrantFixtureOp,
					ClusterId:                 "kind-iori", ServiceAccountId: federationSVA, ClientId: federationClient, KanameOperationId: federationOp,
					ExpiresAt: timestamppb.New(now.Add(time.Hour)), Audience: "urn:iori:vault:workload", OperationId: testOperation,
				}}
			if tc.mutate != nil {
				tc.mutate(op, app)
			}
			opBody, appBody := federationTestJSON(t, op), federationTestJSON(t, app)
			initialBody := appBody
			if tc.rotated {
				changed := proto.Clone(app).(*ioriv1.Application)
				changed.WorkloadEnrollment.ClientId = "soc00000000000000099"
				initialBody = federationTestJSON(t, changed)
			}
			var reads, requestsOnPath atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reads.Add(1)
				w.Header().Set("Content-Type", "application/json")
				if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+testBearer {
					t.Error("enrollment did not use the original Iori credential for read-only requests")
				}
				if r.Header.Get("Idempotency-Key") != "" {
					t.Error("read carried a mutation key")
				}
				if r.URL.Path == tc.retryPath && requestsOnPath.Add(1) <= tc.failures {
					if tc.retryAfter != "" {
						w.Header().Set("Retry-After", tc.retryAfter)
					}
					w.WriteHeader(http.StatusServiceUnavailable)
					body := tc.reply
					if body == "" {
						body = enrollmentUnavailable
					}
					_, _ = w.Write([]byte(body))
					return
				}
				switch r.URL.Path {
				case "/operations/" + testOperation:
					_, _ = w.Write(opBody)
				case applicationListPath + "/" + testApp:
					if tc.recoverCurrent && reads.Load() == 1 {
						if r.URL.RawQuery != "currentWorkloadEnrollment=true" {
							t.Error("recovery did not request the current owner selection")
						}
						_, _ = w.Write(initialBody)
						return
					}
					if r.URL.RawQuery != "workloadEnrollmentOperationId="+testOperation {
						t.Error("the live read did not bind the exact enrollment operation")
					}
					_, _ = w.Write(appBody)
				default:
					t.Error("unexpected Iori endpoint")
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer server.Close()
			cfg := testConfig(t, server)
			cfg.Credentials = func(context.Context) (Credential, error) {
				if tc.rejectSubject && (tc.failures == 0 || requestsOnPath.Load() > 0) {
					return Credential{SubjectID: "user:usr00000000000000002", ClientID: "cli-test", Bearer: testBearer}, nil
				}
				return Credential{SubjectID: workloadGrantFixtureSubject, ClientID: "cli-test", Bearer: testBearer}, nil
			}
			client, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer client.CloseIdleConnections()
			var result *ioriv1.WorkloadEnrollment
			if tc.recoverCurrent {
				result, err = client.ReadCurrentWorkloadEnrollment(t.Context(), address, workloadGrantFixtureSubject)
			} else {
				result, err = client.ReadWorkloadEnrollment(t.Context(), address, testOperation, workloadGrantFixtureSubject)
			}
			wantFailure := tc.wantFailure || tc.mutate != nil
			if reads.Load() != tc.reads || (!wantFailure && (err != nil || !proto.Equal(result, app.WorkloadEnrollment))) ||
				(wantFailure && (err == nil || result != nil)) {
				t.Fatalf("enrollment returned %v, %v after %d reads", result, err, reads.Load())
			}
		})
	}
}

func TestVerifyActiveWorkloadIdentityReadsLiveFederatedKey(t *testing.T) {
	for _, tc := range []struct {
		name  string
		alter func(*iamv1.ServiceAccountOAuthClient)
	}{
		{name: "matching live key"},
		{name: "revoked or missing key", alter: func(key *iamv1.ServiceAccountOAuthClient) { key.Id = "soc00000000000000002" }},
		{name: "wrong credential kind", alter: func(key *iamv1.ServiceAccountOAuthClient) {
			key.CredentialKind = iamv1.CredentialKind_CREDENTIAL_KIND_KEYPAIR
		}},
		{name: "wrong creator", alter: func(key *iamv1.ServiceAccountOAuthClient) { key.CreatedByUserId = "usr00000000000000002" }},
		{name: "wrong expiry", alter: func(key *iamv1.ServiceAccountOAuthClient) { key.ExpiresAt = timestamppb.New(time.Now()) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expected, input := enrollmentVerifierFixture(t)
			expected.SubjectID = workloadGrantFixtureSubject
			account := federationServiceAccount()
			accountOperation := workloadGrantTestOperation(t, workloadGrantFixtureOp, &iamv1.CreateServiceAccountMetadata{
				ServiceAccountId: expected.ServiceAccountID, AccountId: expected.AccountID,
			}, account)
			issued := federationTestResult(input, expected.ExpiresAt)
			issued.Key.CreatedByUserId = workloadGrantFixtureUser
			issuedOperation := workloadGrantTestOperation(t, expected.OperationID, &iamv1.IssueSAKeyMetadata{
				ServiceAccountId: expected.ServiceAccountID, AccountId: expected.AccountID, KeyId: expected.ClientID,
			}, issued)
			key := proto.CloneOf(issued.Key)
			if tc.alter != nil {
				tc.alter(key)
			}
			page := &iamv1.ListSAKeysResponse{Keys: []*iamv1.ServiceAccountOAuthClient{key}}
			replies := map[string][]byte{
				nativeKanameOperationsPath + workloadGrantFixtureOp: federationTestJSON(t, accountOperation),
				nativeKanameOperationsPath + expected.OperationID:   federationTestJSON(t, issuedOperation),
				federationPath:           federationTestJSON(t, account),
				federationPath + "/keys": federationTestJSON(t, page),
			}
			var reads atomic.Int32
			client := workloadGrantTestKaname(t, func(w http.ResponseWriter, r *http.Request) {
				reads.Add(1)
				if r.Method != http.MethodGet || (r.URL.Path == federationPath+"/keys" && r.URL.RawQuery != "pageSize=20") {
					t.Error("unexpected live identity read")
				}
				if body, ok := replies[r.URL.Path]; ok {
					_, _ = w.Write(body)
					return
				}
				w.WriteHeader(http.StatusNotFound)
			})
			err := client.VerifyActiveWorkloadIdentity(t.Context(), expected, workloadGrantFixtureOp)
			if reads.Load() != 4 || (err != nil) != (tc.alter != nil) {
				t.Fatalf("unexpected live identity decision: %v after %d reads", err, reads.Load())
			}
		})
	}
}

func TestRevokeWorkloadGrantVerifiesExactLiveBindingAndReadsTerminalState(t *testing.T) {
	grant := WorkloadProjectGrant(workloadGrantFixtureProject, federationSVA, "secret", workloadGrantFixtureSecret)
	binding := &iamv1.AccessBinding{
		Id: workloadGrantFixtureBinding, ScopeId: grant.ProjectID, ScopeType: projectScope, RoleId: grant.RoleID,
		Subjects: []*iamv1.Subject{grant.Subject}, Status: iamv1.AccessBinding_ACTIVE, GrantedByUserId: workloadGrantFixtureUser,
		Target: &iamv1.AccessTarget{Target: &iamv1.AccessTarget_Resources{Resources: &iamv1.AccessTargetResources{Resources: grant.Targets}}},
	}
	revoked := proto.CloneOf(binding)
	revoked.Status = iamv1.AccessBinding_REVOKED
	revoked.RevokedAt = timestamppb.Now()
	revoked.RevokedByUserId = workloadGrantFixtureUser
	op := workloadGrantTestOperation(t, workloadGrantFixtureOp, &iamv1.RevokeAccessBindingMetadata{AccessBindingId: binding.Id}, revoked)
	foreign := proto.CloneOf(binding)
	foreign.GrantedByUserId = "usr00000000000000002"
	opBody := federationTestJSON(t, op)
	foreignBody, activeBody, revokedBody := federationTestJSON(t, foreign), federationTestJSON(t, binding), federationTestJSON(t, revoked)
	var posted, read atomic.Int32
	var own atomic.Bool
	exactPath := projectBindingPath + "/" + binding.Id
	client := workloadGrantTestKaname(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") != "https://"+r.Host {
			t.Error("grant and revoke must bind the Kaname origin")
		}
		switch r.Method + " " + r.URL.Path {
		case "GET " + exactPath:
			read.Add(1)
			switch {
			case !own.Load():
				_, _ = w.Write(foreignBody)
			case posted.Load() == 0:
				_, _ = w.Write(activeBody)
			default:
				_, _ = w.Write(revokedBody)
			}
		case "POST " + exactPath + ":revoke":
			posted.Add(1)
			if r.Header.Get("Content-Type") != "application/json" {
				t.Error("revocation must use the native JSON route")
			}
			_, _ = w.Write(opBody)
		default:
			t.Error("unexpected revocation request")
			w.WriteHeader(http.StatusNotFound)
		}
	})
	if _, err := client.RevokeWorkloadGrant(t.Context(), workloadGrantFixtureSubject, grant, binding.Id); err == nil || posted.Load() != 0 {
		t.Fatal("revocation accepted a different granter")
	}
	own.Store(true)
	if ticket, err := client.RevokeWorkloadGrant(t.Context(), workloadGrantFixtureSubject, grant, binding.Id); err != nil ||
		ticket.OperationID != workloadGrantFixtureOp || ticket.BindingID != binding.Id {
		t.Fatalf("did not confirm the exact revocation: %+v, %v", ticket, err)
	}
	if ticket, err := client.RevokeWorkloadGrant(t.Context(), workloadGrantFixtureSubject, grant, binding.Id); err != nil ||
		ticket.OperationID != "" || ticket.BindingID != binding.Id || read.Load() != 4 || posted.Load() != 1 {
		t.Fatalf("repeated revoke did not return confirmed state without another write: %+v, %v", ticket, err)
	}
}

func workloadGrantTestOperation(t *testing.T, id string, metadata, response proto.Message) *operation.Operation {
	t.Helper()
	result, err := anypb.New(response)
	if err != nil {
		t.Fatal(err)
	}
	op := &operation.Operation{Id: id, Done: true, PrincipalType: "user", PrincipalId: workloadGrantFixtureUser,
		CreatedBy: workloadGrantFixtureUser, Result: &operation.Operation_Response{Response: result}}
	if metadata != nil {
		op.Metadata, err = anypb.New(metadata)
		if err != nil {
			t.Fatal(err)
		}
	}
	return op
}

func workloadGrantTestKaname(t *testing.T, handler http.HandlerFunc) *ChildRegistrationClient {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") != "Bearer "+nativeBearer {
			t.Error("expected the verified native registration credential")
		}
		handler(w, r)
	}))
	t.Cleanup(server.Close)
	cfg := testConfig(t, server)
	return federationTestClient(t, ChildRegistrationConfig{
		Origin: cfg.Origin, CAFile: cfg.CAFile,
		Credentials: func(context.Context) (Credential, error) {
			return Credential{SubjectID: workloadGrantFixtureSubject, ClientID: "kaname-cli", Bearer: nativeBearer}, nil
		},
	})
}

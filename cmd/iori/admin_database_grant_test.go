// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestAdminDatabaseBindingCheckRecoversVersionInNewSession(t *testing.T) {
	const (
		account   = "acc00000000000000001"
		project   = "prj00000000000000001"
		service   = "sva00000000000000001"
		enrolled  = "ior00000000000000001"
		bindingID = "acb00000000000000001"
		user      = "usr00000000000000001"
		subject   = "user:" + user
		native    = "fixture.registration.bearer"
		primary   = "fixture.primary.bearer"
		timestamp = "2025-10-09T08:53:20.123456Z"
		version   = "initial-1760000000123456"
	)
	for _, tc := range []struct {
		name, change, wantDiagnostic string
		status                       int
		wantError, wantUnavailable   bool
		expectedReads                int32
	}{
		{name: "fresh console before the first controller assignment", expectedReads: 7},
		{name: "lost binding after reconnect", change: "lookup", expectedReads: 8},
		{name: "candidate changed after lookup", change: "lookup drift", expectedReads: 2, wantError: true, wantDiagnostic: "does not match this user's exact workload grant"},
		{name: "receipt agrees with Kaname", change: "saved", expectedReads: 7},
		{name: "unchanged active controller assignment", change: "stable assignment", expectedReads: 7},
		{name: "assignment API absent", change: "assignment absent", expectedReads: 6},
		{name: "assignment read permission is optional", change: "assignment forbidden", expectedReads: 6},
		{name: "registration changed from the saved version", change: "old version", wantDiagnostic: "different version from the saved receipt", wantUnavailable: true, expectedReads: 3},
		{name: "endpoint unavailable", status: http.StatusNotFound, wantDiagnostic: "lookup is unavailable", wantUnavailable: true, expectedReads: 3},
		{name: "registration denied", status: http.StatusForbidden, wantDiagnostic: "Kaname denied", wantUnavailable: true, expectedReads: 3},
		{name: "login expired", status: http.StatusUnauthorized, wantDiagnostic: "current Kaname registration login at ACR 2", wantError: true, expectedReads: 3},
		{name: "receipt points to another account", change: "foreign receipt", wantDiagnostic: "exact coordinates", wantUnavailable: true, expectedReads: 3},
		{name: "malformed receipt", change: "malformed", wantDiagnostic: "invalid Kaname PostgreSQL registration receipt", wantUnavailable: true, expectedReads: 3},
		{name: "source moved to another request", change: "source drift", wantDiagnostic: "accepted PostgreSQL request changed", wantError: true, expectedReads: 4},
		{name: "environment moved to another account", change: "account drift", wantDiagnostic: "Iori Environment", wantError: true, expectedReads: 4},
		{name: "current app enrollment changed", change: "enrollment drift", wantDiagnostic: "workload enrollment changed", wantError: true, expectedReads: 6},
		{name: "current controller assignment changed", change: "assignment drift", wantDiagnostic: "controller assignment changed", wantError: true, expectedReads: 7},
		{name: "assignment belongs to another account", change: "foreign assignment", wantDiagnostic: "controller assignment belongs to a different Environment", wantError: true, expectedReads: 2},
		{name: "confirmed grant has another granter", change: "foreign binding", wantDiagnostic: "does not match this user's exact workload grant", wantError: true, expectedReads: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			grant := ioriclient.WorkloadProjectGrant(project, service, "database", dbCatalogSource)
			address := &ioriv1.EnvironmentAddress{
				AccountId: account, ProjectId: project, ApplicationId: getTestApp, EnvironmentId: dbCatalogEnv,
			}
			command := "grant --app " + getTestApp + " --env " + dbCatalogEnv + " --database primary --binding " + bindingID
			discover := strings.HasPrefix(tc.change, "lookup")
			if discover {
				command = "get --app app/" + getTestApp + " --env env/" + dbCatalogEnv + " --database primary"
			}
			options, err := parseAdminWorkload(strings.Fields(command))
			if err != nil {
				t.Fatal(err)
			}
			at := time.Now().UTC().Truncate(time.Millisecond)
			enrollment := &ioriv1.WorkloadEnrollment{
				OperationId: enrolled, ClusterId: "fixture-cluster", Audience: "urn:iori:fixture:workload",
				ServiceAccountId: service, ClientId: "soc00000000000000001", KanameOperationId: "iop00000000000000001",
				ServiceAccountOperationId: "iop00000000000000002", ExpiresAt: timestamppb.New(at.Add(time.Hour)),
			}
			target := adminWorkloadTarget{grant: grant, address: address, enrollment: enrollment}
			binding := &iamv1.AccessBinding{
				Id: bindingID, Status: iamv1.AccessBinding_ACTIVE, ScopeId: project, ScopeType: "iam.project",
				RoleId: grant.RoleID, Subjects: []*iamv1.Subject{grant.Subject}, GrantedByUserId: user,
				CreatedAt: timestamppb.New(time.UnixMicro(1780000000123456)), MaterializedAt: timestamppb.New(at),
				Target: &iamv1.AccessTarget{Target: &iamv1.AccessTarget_Resources{Resources: &iamv1.AccessTargetResources{Resources: grant.Targets}}},
			}
			view := databaseOrderCatalogFixture()
			view.Environment.AccountId, view.Environment.ProjectId = account, project
			app := &ioriv1.Application{
				Id: getTestApp, AccountId: account, ProjectId: project, Name: "fixture", Registration: "confirmed",
				CreatedAt: timestamppb.New(at), WorkloadEnrollment: proto.CloneOf(enrollment),
			}
			packed, err := anypb.New(&ioriv1.WorkloadEnrollmentReceipt{
				Application: &ioriv1.ApplicationAddress{AccountId: account, ProjectId: project, ApplicationId: getTestApp},
				CommittedAt: timestamppb.New(at), Result: "enrolled",
			})
			if err != nil {
				t.Fatal(err)
			}
			op := &operation.Operation{
				Id: enrolled, Done: true, PrincipalType: "user", PrincipalId: user, CreatedBy: user,
				CreatedAt: timestamppb.New(at), ModifiedAt: timestamppb.New(at), Result: &operation.Operation_Response{Response: packed},
			}
			assignment := &ioriv1.AssignmentView{Address: proto.CloneOf(address), State: "not_requested", LastGeneration: proto.Int64(0)}
			currentAssignment := proto.CloneOf(assignment)
			registrationAccount := account
			switch tc.change {
			case "foreign receipt":
				registrationAccount = "acc00000000000000002"
			case "source drift":
				view.DatabaseOrderTargets[0].SourceId, view.DatabaseOrderTargets[1].SourceId = dbCatalogSource, dbCatalogOther
			case "account drift":
				view.Environment.AccountId = "acc00000000000000002"
			case "enrollment drift":
				app.WorkloadEnrollment.ClientId = "soc00000000000000002"
			case "foreign binding", "lookup drift":
				binding.GrantedByUserId = "usr00000000000000002"
			case "foreign assignment":
				assignment.Address.AccountId = "acc00000000000000002"
			case "stable assignment", "assignment drift":
				currentAssignment.State, currentAssignment.LastGeneration = "active", proto.Int64(1)
				currentAssignment.PlanState, currentAssignment.ProtectedTargetsDigest = proto.String("usable"), proto.String(describeTestDigest)
				currentAssignment.Active = &ioriv1.AssignmentEntry{
					Generation: 1, ControllerSubjectId: "sva00000000000000003",
					RequestedAt: timestamppb.New(at), ActivatedAt: timestamppb.New(at),
				}
				if tc.change == "stable assignment" {
					assignment = proto.CloneOf(currentAssignment)
				}
			}
			marshal := func(message proto.Message) []byte {
				t.Helper()
				raw, err := protojson.Marshal(message)
				if err != nil {
					t.Fatal(err)
				}
				return raw
			}
			bindingBody, viewBody, appBody, opBody := marshal(binding), marshal(view), marshal(app), marshal(op)
			assignmentBody, currentAssignmentBody := marshal(assignment), marshal(currentAssignment)
			regBody := fmt.Sprintf(`{"sourceId":%q,"accountId":%q,"projectId":%q,"applicationId":%q,"environmentId":%q,"serviceAccountId":%q,"accessBindingId":%q,"version":%q}`,
				dbCatalogSource, registrationAccount, project, getTestApp, dbCatalogEnv, service, bindingID, timestamp)
			if tc.change == "malformed" {
				regBody = `{"private-data":`
			}

			var reads atomic.Int32
			const marker = "private-error-body"
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := reads.Add(1)
				if r.Method != http.MethodGet || r.Header.Get("Idempotency-Key") != "" {
					t.Error("binding recovery performed a write")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				if discover {
					if n == 1 {
						q := r.URL.Query()
						if r.URL.Path != "/iam/v1/projects/"+project+"/ioriGrants" || r.Header.Get("Authorization") != "Bearer "+native ||
							r.Header.Get("Origin") != "https://"+r.Host || len(q) != 4 || q.Get("grantedByUserId") != user ||
							q.Get("serviceAccountId") != service || q.Get("targetType") != "iori.database" || q.Get("targetId") != dbCatalogSource {
							t.Error("lookup did not use the exact authorized application account, source and grant author")
						}
						fmt.Fprintf(w, `{"bindingId":%q}`, bindingID)
						return
					}
					n--
				}
				switch r.URL.Path {
				case "/iam/v1/accessBindings/" + bindingID:
					if n != 1 || r.Header.Get("Authorization") != "Bearer "+native {
						t.Error("the exact binding was not checked first under the registration login")
					}
					_, _ = w.Write(bindingBody)
				case "/iam/v1/childRegistrations/iori/database/" + dbCatalogSource:
					if n != 3 || r.Header.Get("Authorization") != "Bearer "+native ||
						r.URL.Query().Get("account_id") != account || r.URL.Query().Get("access_binding_id") != bindingID ||
						r.URL.Query().Get("service_account_id") != service || r.URL.Query().Get("project_id") != project ||
						r.URL.Query().Get("application_id") != getTestApp || r.URL.Query().Get("environment_id") != dbCatalogEnv {
						t.Error("the registration read did not use the verified binding coordinates")
					}
					if tc.status != 0 {
						w.WriteHeader(tc.status)
						_, _ = w.Write([]byte(`{"message":"` + marker + `"}`))
						return
					}
					_, _ = w.Write([]byte(regBody))
				case "/iori/v1/environments/" + dbCatalogEnv + "/controllerAssignment":
					if (n != 2 && n != 7) || r.Header.Get("Authorization") != "Bearer "+primary {
						t.Error("the controller assignment was not read under the Iori login around the Kaname registration read")
					}
					switch tc.change {
					case "assignment absent":
						w.WriteHeader(http.StatusNotFound)
						return
					case "assignment forbidden":
						w.WriteHeader(http.StatusForbidden)
						fmt.Fprintf(w, `{"code":7,"message":%q,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"iori.kacho.cloud","reason":"FORBIDDEN_ACTION"}]}`, marker)
						return
					}
					if n == 2 {
						_, _ = w.Write(assignmentBody)
					} else {
						_, _ = w.Write(currentAssignmentBody)
					}
				case "/iori/v1/environments/" + dbCatalogEnv:
					if n != 4 || r.Header.Get("Authorization") != "Bearer "+primary {
						t.Error("the current order was not rechecked under the Iori login")
					}
					_, _ = w.Write(viewBody)
				case "/operations/" + enrolled:
					if n != 5 || r.Header.Get("Authorization") != "Bearer "+primary {
						t.Error("the enrollment receipt was not rechecked under the Iori login")
					}
					_, _ = w.Write(opBody)
				case "/iori/v1/applications/" + getTestApp:
					if n != 6 || r.Header.Get("Authorization") != "Bearer "+primary ||
						r.URL.RawQuery != "workloadEnrollmentOperationId="+enrolled {
						t.Error("the live enrollment was not rechecked against the exact receipt")
					}
					_, _ = w.Write(appBody)
				default:
					t.Error("binding recovery used an unexpected endpoint")
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			t.Cleanup(server.Close)
			dir := protectedFixtureDir(t)
			kaname := adminWorkloadTestClient(t, server, dir, func(context.Context) (ioriclient.Credential, error) {
				return ioriclient.Credential{SubjectID: subject, ClientID: "registration-client", Bearer: native}, nil
			})
			iori, err := ioriclient.New(ioriclient.Config{
				Origin: server.URL, CAFile: filepath.Join(dir, "ca.pem"),
				Credentials: func(context.Context) (ioriclient.Credential, error) {
					return ioriclient.Credential{SubjectID: subject, ClientID: "iori-client", Bearer: primary}, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(iori.CloseIdleConnections)
			file, err := adminProjectGrantFile(dir, server.URL, subject, grant)
			if err != nil {
				t.Fatal(err)
			}
			var saved []byte
			if tc.change == "saved" || tc.change == "old version" {
				savedVersion := version
				if tc.change == "old version" {
					savedVersion = "initial-1760000000123455"
				}
				err := saveAdminProjectGrant(file, adminProjectGrantState{
					Ticket:               ioriclient.KanameProjectGrantTicket{OperationID: "iop00000000000000004", BindingID: bindingID},
					DatabaseRegistration: &adminDatabaseGrantRegistration{SourceID: dbCatalogSource, Version: savedVersion},
				})
				if err != nil {
					t.Fatal(err)
				}
				saved, err = os.ReadFile(file)
				if err != nil {
					t.Fatal(err)
				}
			}
			var output, diagnostics bytes.Buffer
			err = completeAdminWorkload(t.Context(), iori, kaname, target, options, subject, file, kaname.ReadWorkloadGrant, &output, &diagnostics)
			if reads.Load() != tc.expectedReads {
				t.Fatalf("completed %d reads, want %d. Error %v", reads.Load(), tc.expectedReads, err)
			}
			observed := diagnostics.String()
			if err != nil {
				observed += err.Error()
			}
			if !strings.Contains(observed, tc.wantDiagnostic) || strings.Contains(observed+output.String(), marker) ||
				strings.Contains(observed, timestamp) || strings.Contains(observed+output.String(), "initial-1780000000123456") {
				t.Fatalf("unsafe or missing diagnostic %q, output %q", observed, output.String())
			}
			current, readErr := os.ReadFile(file)
			if saved == nil && !os.IsNotExist(readErr) || saved != nil && (readErr != nil || !bytes.Equal(saved, current)) {
				t.Fatal("binding recovery changed the original saved grant receipt")
			}
			if tc.wantError {
				if err == nil || output.Len() != 0 {
					t.Fatalf("failed binding check yielded stdout %q and error %v", output.String(), err)
				}
				return
			}
			var result adminWorkloadResult
			if err != nil || json.Unmarshal(output.Bytes(), &result) != nil || result.Status != "ACTIVE" ||
				result.BindingID != bindingID || result.Target.GetId() != dbCatalogSource || result.OperationID != "" {
				t.Fatalf("invalid binding check result %q, error %v", output.String(), err)
			}
			if tc.wantUnavailable {
				if result.DatabaseVersionStatus != "unavailable" || strings.Contains(output.String(), `"databaseVersion":`) {
					t.Fatalf("unverified registration returned a version %q", output.String())
				}
			} else if result.DatabaseVersion != version || result.DatabaseVersionStatus != "" || diagnostics.Len() != 0 {
				t.Fatalf("the exact Kaname registration version was not recovered %q, diagnostics %q", output.String(), diagnostics.String())
			}
		})
	}
}

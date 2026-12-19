// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
)

const (
	membershipTestAccount   = "acc00000000000000001"
	membershipTestOwner     = "usr00000000000000001"
	membershipTestSubject   = "user:" + membershipTestOwner
	membershipTestCandidate = "usr00000000000000002"
	membershipTestUser      = "usr00000000000000003"
	membershipTestID        = "mbr-0123456789abcdef0"
	membershipTestEmail     = "another.user+iori@example.test"
	membershipTestOperation = "iop00000000000000001"
	membershipTestRead      = "/operations/" + membershipTestOperation
)

func TestKanameMembershipInviteAndRecoverOriginalOperation(t *testing.T) {
	pending, membership := membershipTestReceipt(t)
	pendingJSON := federationTestJSON(t, pending)
	// A concurrent registration won the race for the address. The resulting
	// Membership is authoritative for the user with either membership state.
	pending.Done = true
	pending.Result = &operation.Operation_Response{Response: projectCreateTestAny(t, membership)}
	confirmedJSON := federationTestJSON(t, pending)
	membership.State = iamv1.Membership_ACTIVE
	pending.Result = &operation.Operation_Response{Response: projectCreateTestAny(t, membership)}
	activeJSON := federationTestJSON(t, pending)
	var posts, reads atomic.Int32
	client := newProjectCreateTestClient(t, membershipTestSubject, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /iam/v1/memberships":
			posts.Add(1)
			var body map[string]string
			if r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Origin") != "https://"+r.Host ||
				json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 2 ||
				body["accountId"] != membershipTestAccount || body["email"] != membershipTestEmail {
				t.Error("expected a membership-only invitation scoped to the selected account")
			}
			_, _ = w.Write(pendingJSON)
		case "GET " + membershipTestRead:
			if r.ContentLength != 0 {
				t.Error("expected a bodyless read of the saved operation")
			}
			if reads.Add(1) == 1 {
				_, _ = w.Write(confirmedJSON)
			} else {
				_, _ = w.Write(activeJSON)
			}
		default:
			t.Error("unexpected route or method")
			w.WriteHeader(http.StatusNotFound)
		}
	})
	ticket, err := client.StartKanameMembershipInvite(t.Context(), membershipTestSubject, membershipTestAccount, membershipTestEmail)
	want := KanameMembershipTicket{OperationID: membershipTestOperation, AccountID: membershipTestAccount, Status: KanameMembershipPending}
	if err != nil || ticket != want {
		t.Fatalf("start = %+v, %v", ticket, err)
	}
	finished, err := client.PollKanameMembershipInvite(t.Context(), membershipTestSubject, ticket)
	assertMembershipTestResult(t, finished, err, "PENDING")
	recovered, err := client.GetKanameMembershipInvite(t.Context(), membershipTestSubject, ticket.OperationID)
	assertMembershipTestResult(t, recovered, err, "ACTIVE")
	if posts.Load() != 1 || reads.Load() != 2 {
		t.Fatalf("expected one POST and two GETs, got %d POST and %d GET", posts.Load(), reads.Load())
	}
}

func TestKanameMembershipRejectsUnverifiedOperation(t *testing.T) {
	for _, tc := range []struct {
		name  string
		alter func(*testing.T, *operation.Operation, *iamv1.Membership)
	}{
		{"another owner", func(_ *testing.T, op *operation.Operation, _ *iamv1.Membership) {
			op.PrincipalId, op.CreatedBy = membershipTestUser, membershipTestUser
		}},
		{"another creator", func(_ *testing.T, op *operation.Operation, _ *iamv1.Membership) {
			op.CreatedBy = membershipTestUser
		}},
		{"another operation", func(_ *testing.T, op *operation.Operation, _ *iamv1.Membership) {
			op.Id = "iop00000000000000002"
		}},
		{"another account", func(t *testing.T, op *operation.Operation, m *iamv1.Membership) {
			m.AccountId = "acc00000000000000002"
			op.Metadata = projectCreateTestAny(t, &iamv1.CreateMembershipMetadata{AccountId: m.AccountId, UserId: membershipTestCandidate})
		}},
		{"wrong metadata type", func(t *testing.T, op *operation.Operation, _ *iamv1.Membership) {
			op.Metadata = projectCreateTestAny(t, &iamv1.CreateProjectMetadata{AccountId: membershipTestAccount})
		}},
		{"wrong result account", func(_ *testing.T, _ *operation.Operation, m *iamv1.Membership) {
			m.AccountId = "acc00000000000000002"
		}},
		{"wrong membership ID", func(_ *testing.T, _ *operation.Operation, m *iamv1.Membership) {
			m.Id = membershipTestUser
		}},
		{"wrong result user", func(_ *testing.T, _ *operation.Operation, m *iamv1.Membership) {
			m.UserId = membershipTestID
		}},
		{"unknown membership state", func(_ *testing.T, _ *operation.Operation, m *iamv1.Membership) {
			m.State = iamv1.Membership_STATE_UNSPECIFIED
		}},
		{"response before completion", func(_ *testing.T, op *operation.Operation, _ *iamv1.Membership) {
			op.Done = false
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			op, membership := membershipTestReceipt(t)
			op.Done = true
			tc.alter(t, op, membership)
			op.Result = &operation.Operation_Response{Response: projectCreateTestAny(t, membership)}
			want := KanameMembershipTicket{OperationID: membershipTestOperation, AccountID: membershipTestAccount, Status: KanameMembershipPending}
			ticket, err := verifyKanameMembershipInvite(op, membershipTestSubject, want)
			if ExitCode(err) != 1 || ticket.Result != nil || ticket.Status == KanameMembershipSucceeded {
				t.Fatalf("unverified operation yielded %+v, %v", ticket, err)
			}
		})
	}
}

func TestKanameMembershipRejectsUnknownPostWithoutReplay(t *testing.T) {
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusServiceUnavailable, http.StatusOK} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var posts atomic.Int32
			op, _ := membershipTestReceipt(t)
			// A valid-looking acceptance for a different address is also ambiguous.
			op.Description = "Create membership of private@example.test in account " + membershipTestAccount
			raw := federationTestJSON(t, op)
			client := newProjectCreateTestClient(t, membershipTestSubject, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != membershipCreatePath {
					t.Error("unexpected exchange after the invitation request")
				}
				posts.Add(1)
				w.Header().Set("Location", "/unexpected")
				w.WriteHeader(status)
				_, _ = w.Write(raw)
			})
			ticket, err := client.StartKanameMembershipInvite(t.Context(), membershipTestSubject, membershipTestAccount, membershipTestEmail)
			if posts.Load() != 1 || ticket != (KanameMembershipTicket{}) || !errors.Is(err, ErrKanameMembershipInviteUncertain) ||
				!errors.Is(err, ErrAmbiguous) || strings.Contains(err.Error(), "@") {
				t.Fatalf("expected an unknown POST outcome, got %+v, %v after %d exchanges", ticket, err, posts.Load())
			}
		})
	}
}

func TestKanameMembershipReadsSanitizedTerminalFailure(t *testing.T) {
	op, _ := membershipTestReceipt(t)
	op.Done = true
	op.Result = &operation.Operation_Error{Error: &statuspb.Status{Code: int32(codes.PermissionDenied), Message: membershipTestEmail}}
	raw := federationTestJSON(t, op)
	client := newProjectCreateTestClient(t, membershipTestSubject, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != membershipTestRead {
			t.Error("expected one status read")
		}
		_, _ = w.Write(raw)
	})
	ticket, err := client.GetKanameMembershipInvite(t.Context(), membershipTestSubject, membershipTestOperation)
	if ticket.Status != KanameMembershipFailed || ticket.OperationID != membershipTestOperation || ticket.AccountID != membershipTestAccount ||
		ticket.Result != nil || ExitCode(err) != 4 || !errors.Is(err, ErrKanameMembershipInviteRejected) || strings.Contains(err.Error(), "@") {
		t.Fatalf("terminal failure = %+v, %v", ticket, err)
	}
}

func TestKanameMembershipChecksInputBeforeSending(t *testing.T) {
	client := newProjectCreateTestClient(t, "user:"+membershipTestUser, func(w http.ResponseWriter, r *http.Request) {
		t.Error("invalid request reached Kaname")
	})
	if _, err := client.StartKanameMembershipInvite(t.Context(), membershipTestSubject, membershipTestAccount, membershipTestEmail); ExitCode(err) != 3 || !errors.Is(err, ErrKanameMembershipInviteRejected) {
		t.Fatalf("wrong credential yielded %v", err)
	}
	if _, err := client.GetKanameMembershipInvite(t.Context(), membershipTestSubject, "../memberships"); ExitCode(err) != 2 {
		t.Fatalf("invalid operation ID yielded %v", err)
	}
	if _, err := client.PollKanameMembershipInvite(t.Context(), membershipTestSubject, KanameMembershipTicket{OperationID: membershipTestOperation}); ExitCode(err) != 2 {
		t.Fatalf("poll without an account yielded %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := client.StartKanameMembershipInvite(ctx, membershipTestSubject, membershipTestAccount, membershipTestEmail); !errors.Is(err, context.Canceled) || errors.Is(err, ErrAmbiguous) {
		t.Fatalf("pre-dispatch cancellation yielded %v", err)
	}
}

func TestKanameMembershipValidatesBareEmail(t *testing.T) {
	for _, email := range []string{
		"",
		"Display Name <private@example.test>",
		"<private@example.test>",
		"private@example.test(comment)",
		"\"private\"@example.test",
		"private@example",
		"bad\naddress@example.test",
		"bad\x00address@example.test",
		"bad\u00a0address@example.test",
		"bad\u200daddress@example.test",
		"bad\u034faddress@example.test",
		"bad\ufe0faddress@example.test",
		strings.Repeat("x", 250) + "@example.test",
	} {
		if ValidKanameMembershipInvite(membershipTestAccount, email) {
			t.Errorf("accepted invalid email %q", email)
		}
	}
	for _, email := range []string{membershipTestEmail, "MiXeD+Tag@Example.Test", "δοκιμή@παράδειγμα.δοκιμή"} {
		if !ValidKanameMembershipInvite(membershipTestAccount, email) {
			t.Errorf("rejected valid email %q", email)
		}
	}
}

func membershipTestReceipt(t *testing.T) (*operation.Operation, *iamv1.Membership) {
	t.Helper()
	return &operation.Operation{
			Id: membershipTestOperation, Description: "Create membership of " + membershipTestEmail + " in account " + membershipTestAccount,
			PrincipalType: "user", PrincipalId: membershipTestOwner, CreatedBy: membershipTestOwner,
			PrincipalDisplayName: membershipTestEmail,
			Metadata:             projectCreateTestAny(t, &iamv1.CreateMembershipMetadata{AccountId: membershipTestAccount, UserId: membershipTestCandidate}),
		}, &iamv1.Membership{
			Id: membershipTestID, AccountId: membershipTestAccount, UserId: membershipTestUser, State: iamv1.Membership_PENDING,
			AccountName: membershipTestEmail, InvitedBy: membershipTestOwner,
		}
}

func assertMembershipTestResult(t *testing.T, ticket KanameMembershipTicket, err error, state string) {
	t.Helper()
	want := KanameMembership{MembershipID: membershipTestID, AccountID: membershipTestAccount, UserID: membershipTestUser, State: state}
	if err != nil || ticket.Status != KanameMembershipSucceeded || ticket.OperationID != membershipTestOperation ||
		ticket.AccountID != membershipTestAccount || ticket.Result == nil || *ticket.Result != want {
		t.Fatalf("completed operation = %+v, %v", ticket, err)
	}
	raw, err := json.Marshal(ticket)
	if err != nil || strings.Contains(string(raw), membershipTestEmail) || strings.Contains(string(raw), membershipTestCandidate) ||
		strings.Contains(string(raw), membershipTestOwner) {
		t.Fatal("invitation receipt exposed unneeded operation fields")
	}
}

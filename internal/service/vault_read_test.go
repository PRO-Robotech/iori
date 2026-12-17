// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestGetConfigWaitsOnlyForAuthorizedPendingACL(t *testing.T) {
	for _, tc := range []struct {
		name              string
		pending           int
		subject           string
		deadline          time.Duration
		firstError        error
		revokeBeforeRetry bool
		moveBeforeRetry   bool
		failWAL           bool
		revokeOnDispatch  bool
		want              codes.Code
		attempts, reads   int
		dispatches        int
	}{
		{name: "normal", attempts: 1, reads: 2, dispatches: 1},
		{name: "two pending observations", pending: 2, attempts: 3, reads: 4, dispatches: 1},
		{name: "bounded attempts", pending: 8, want: codes.Unavailable, attempts: 5, reads: 5},
		{name: "client deadline", pending: 1, deadline: 100 * time.Millisecond, want: codes.Unavailable, attempts: 1, reads: 1},
		{name: "service account", pending: 1, subject: "service_account:reader", want: codes.Unavailable, attempts: 1, reads: 1},
		{name: "generic unavailability", firstError: vaultkv.ErrUnavailable, want: codes.Unavailable, attempts: 1, reads: 1},
		{name: "explicit denial", firstError: vaultkv.ErrPermissionDenied, want: codes.NotFound, attempts: 1, reads: 1},
		{name: "authorization revoked before retry", pending: 1, revokeBeforeRetry: true, want: codes.NotFound, attempts: 1, reads: 2},
		{name: "head moved before retry", pending: 1, moveBeforeRetry: true, want: codes.Unavailable, attempts: 1, reads: 2},
		{name: "WAL unavailable before retry", pending: 1, failWAL: true, want: codes.Unavailable, attempts: 1, reads: 2},
		{name: "authorization revoked after dispatch", pending: 1, revokeOnDispatch: true, want: codes.NotFound, attempts: 2, reads: 2, dispatches: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := &configACLFixture{item: store.VaultItem{
					Address: store.Address{
						AccountID: "acc0123456789abcdefg", ProjectID: "prj0123456789abcdefg",
						ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-123456789abcdefgh",
					},
					ID: "icf-0123456789abcdefg", Kind: "config", Version: 2,
					SourceVersion: "2026-11-20T01:02:03Z", Keys: []string{"SETTING"},
				}}
				subject := tc.subject
				if subject == "" {
					subject = "user:reader"
				}
				actor := access.Actor{SubjectID: subject, ClientID: "portal", ExpiresAt: time.Now().Add(time.Minute)}
				ctx := WithAttempt(t.Context(), actor, "request-id", "", store.PublicAudience)
				if tc.deadline > 0 {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, tc.deadline)
					defer cancel()
				}
				target := vaultTarget(f.item.Address, f.item.Kind, f.item.ID, f.item.Version)
				const value = "config-v2"
				marker, err := vaultkv.MarkerName(strings.Repeat("A", 43))
				if err != nil {
					t.Fatal(err)
				}
				body := fmt.Appendf(nil,
					`{"data":{"metadata":{"version":1,"destroyed":false,"deletion_time":""},"data":{%q:"1","SETTING":%q}}}`, marker, value)
				attempts := make(map[string]bool)
				dispatches, charged := 0, 0
				client, err := vaultkv.NewProtected(vaultkv.Config{
					Endpoint: vaultkv.Endpoint{Origin: "https://vault.example", KVMount: "iori", AuthMode: vaultkv.AuthProtectedOAuth},
					Timeout:  vaultkv.MaxOperationTime,
				}, configACLExecutor(func(_ context.Context, op vaultkv.ProtectedOperation) (vaultkv.ProtectedResponse, error) {
					r := op.Request
					if r.Target != target || r.Access.Actor != actor || r.Purpose != vaultkv.PurposeRead ||
						r.Access.RPC != ioriv1.ConfigService_Get_FullMethodName || r.Operation != vaultkv.OperationDataRead ||
						r.Deadline.Sub(r.StartedAt) > vaultkv.MaxOperationTime || r.AttemptID == "" || attempts[r.AttemptID] {
						t.Fatalf("invalid protected Config read attempt %+v", r)
					}
					if tc.deadline == 0 && r.Deadline.Sub(r.StartedAt) != vaultkv.MaxOperationTime {
						t.Fatal("fresh attempt lost its normal protected operation window")
					}
					attempts[r.AttemptID] = true
					if len(attempts) == 1 {
						f.revoked = tc.revokeBeforeRetry
						f.failWAL = tc.failWAL
						if tc.moveBeforeRetry {
							f.item.Version++
						}
						if tc.firstError != nil {
							return vaultkv.ProtectedResponse{}, tc.firstError
						}
					}
					if len(attempts) <= tc.pending {
						return vaultkv.ProtectedResponse{}, vaultkv.ErrConfigACLNotApplied
					}
					dispatches++
					f.revoked = tc.revokeOnDispatch
					return vaultkv.ProtectedResponse{StatusCode: http.StatusOK, Body: body}, nil
				}))
				if err != nil {
					t.Fatal(err)
				}
				f.item.Path, err = client.Path(target)
				if err != nil {
					t.Fatal(err)
				}
				service := &Service{authority: f, registration: f, vault: &vaultResources{repo: f, transport: client, registration: f},
					requestQuota: func(_ context.Context, _ string, _ store.Address, mutation bool) (time.Duration, error) {
						charged++
						if mutation {
							t.Fatal("Config read incurred mutation quota")
						}
						return 0, nil
					}}
				reply, err := service.Configs().Get(ctx, &ioriv1.GetConfigRequest{ConfigId: target.ResourceID, IncludeValues: proto.Bool(true)})
				if status.Code(err) != tc.want || charged != 1 || len(attempts) != tc.attempts || f.reads != tc.reads || dispatches != tc.dispatches {
					t.Fatalf("Get: %v; quota=%d attempt=%d WAL read=%d dispatch=%d", err, charged, len(attempts), f.reads, dispatches)
				}
				if tc.want == codes.OK {
					if reply.GetConfig().GetVersion() != 2 || len(reply.GetValues()) != 1 || reply.GetValues()["SETTING"] != value || f.audits != 1 {
						t.Fatal("successful Get did not return exactly version 2 and audit once")
					}
				} else if reply != nil || f.audits != 0 {
					t.Fatal("unsuccessful Get exposed values or wrote a read audit")
				}
			})
		})
	}
}

type configACLExecutor func(context.Context, vaultkv.ProtectedOperation) (vaultkv.ProtectedResponse, error)

func (e configACLExecutor) Execute(ctx context.Context, operation vaultkv.ProtectedOperation) (vaultkv.ProtectedResponse, error) {
	return e(ctx, operation)
}

type configACLFixture struct {
	VaultRepository
	access.Authority
	item             store.VaultItem
	revoked, failWAL bool
	reads, audits    int
}

func (f *configACLFixture) Confirmed(context.Context, store.Address) (bool, error) { return true, nil }

func (f *configACLFixture) LocateVaultItem(context.Context, string, string) (*store.VaultItem, error) {
	item := f.item
	return &item, nil
}

func (f *configACLFixture) ReadVaultItem(context.Context, store.Address, string, string, int64) (*store.VaultItem, error) {
	f.reads++
	if f.failWAL {
		return nil, store.ErrWALAuthorityUnavailable
	}
	item := f.item
	return &item, nil
}

func (f *configACLFixture) Check(_ context.Context, _ access.Actor, _, relation string) (bool, error) {
	return relation != "v_readconfigvalues" || !f.revoked, nil
}

func (f *configACLFixture) CheckVaultRegistration(_ context.Context, query VaultRegistrationQuery) (VaultRegistrationQuery, VaultRegistrationState, error) {
	return query, VaultRegistered, nil
}

func (f *configACLFixture) AuditVaultRead(context.Context, store.VaultReadAudit) error {
	f.audits++
	return nil
}

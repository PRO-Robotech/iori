// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	maintenanceTestBearer = "original-operator-token"
	maintenanceTestID     = "d52b1878-28cc-45ed-8ada-92fc6e27728b"
)

var maintenanceTestInput = VaultIntentCloseInput{
	EnvironmentID: "ien-00000000000000001", IntentID: "ior00000000000000001",
	Reason: "incident_stop", TicketID: "INC-103", IdempotencyKey: "maintenance-key-0001",
}

type maintenanceFixture struct {
	t                           *testing.T
	calls                       []string
	actor                       access.Actor
	env                         store.Environment
	contourExpiry               time.Time
	authErr, contourErr, iamErr error
	allowed, registered         bool
	closeErr                    error
	saved                       *store.VaultCloseReceipt
	fingerprint                 store.VaultFingerprint
	requestID                   string
}

func newMaintenanceFixture(t *testing.T) *maintenanceFixture {
	t.Helper()
	return &maintenanceFixture{
		t: t, actor: access.Actor{SubjectID: "user:operator", ClientID: "portal", AccountID: "account-a", ExpiresAt: time.Now().Add(time.Minute)},
		env: store.Environment{Confirmed: true, Address: store.Address{
			AccountID: "account-a", ProjectID: "project-a", ApplicationID: "iap-00000000000000001", EnvironmentID: maintenanceTestInput.EnvironmentID,
		}},
		contourExpiry: time.Now().Add(30 * time.Second), allowed: true, registered: true,
		requestID: maintenanceTestID,
	}
}

func (f *maintenanceFixture) Authenticate(_ context.Context, bearer string) (access.Actor, error) {
	f.calls = append(f.calls, "authenticate")
	if bearer != maintenanceTestBearer {
		f.t.Fatalf("authenticate bearer %q", bearer)
	}
	return f.actor, f.authErr
}

func (f *maintenanceFixture) AdmitVaultIntentClose(_ context.Context, actor access.Actor, env, intent string) (time.Time, error) {
	f.calls = append(f.calls, "maintenance")
	if actor != f.actor || env != maintenanceTestInput.EnvironmentID || intent != maintenanceTestInput.IntentID {
		f.t.Fatal("maintenance admission used the wrong operator or target")
	}
	return f.contourExpiry, f.contourErr
}

func (f *maintenanceFixture) Check(_ context.Context, actor access.Actor, object, relation string) (bool, error) {
	f.calls = append(f.calls, "kaname")
	if actor != f.actor || object != "iori_environment:"+maintenanceTestInput.EnvironmentID || relation != "v_closevaultintent" {
		f.t.Fatal("Kaname received a nonexact permission question")
	}
	return f.allowed, f.iamErr
}

func (f *maintenanceFixture) GetEnvironment(_ context.Context, id string) (store.Environment, error) {
	f.calls = append(f.calls, "environment")
	if id != maintenanceTestInput.EnvironmentID {
		f.t.Fatal("wrong Environment lookup")
	}
	return f.env, nil
}

func (f *maintenanceFixture) Confirmed(_ context.Context, address store.Address) (bool, error) {
	f.calls = append(f.calls, "registration")
	if address != f.env.Address {
		f.t.Fatal("wrong registration footprint")
	}
	return f.registered, nil
}

func (f *maintenanceFixture) CloseVaultIntent(ctx context.Context, request store.VaultCloseRequest) (*store.VaultCloseReceipt, error) {
	f.calls = append(f.calls, "close")
	end, hasDeadline := ctx.Deadline()
	if !hasDeadline || time.Until(end) > 3*time.Second || end.After(f.contourExpiry) || end.After(f.actor.ExpiresAt) ||
		request.Address != f.env.Address ||
		request.IntentID != maintenanceTestInput.IntentID || request.OwnerAccountID != f.env.Address.AccountID ||
		request.Actor != (store.Creator{SubjectID: f.actor.SubjectID, SubjectKind: "user", ClientID: f.actor.ClientID}) ||
		request.RequestID != f.requestID || request.Key != maintenanceTestInput.IdempotencyKey ||
		request.TicketID != maintenanceTestInput.TicketID || request.OperationID == request.IntentID {
		f.t.Fatal("close transaction lost the exact request or credential lifetime")
	}
	if f.closeErr != nil {
		return nil, f.closeErr
	}
	if f.saved != nil {
		if request.Reason != f.saved.Reason {
			return nil, store.ErrIdempotencyConflict
		}
		mac, err := request.MatchFingerprint(f.fingerprint.RuleVersion, f.fingerprint.KeyID)
		if err != nil {
			return nil, err
		}
		if mac != f.fingerprint.MAC || request.Fingerprint.KeyID == f.fingerprint.KeyID {
			f.t.Fatal("receipt replay ignored the retained key")
		}
		return f.saved, nil
	}
	at := time.Now().UTC().Truncate(time.Second)
	f.fingerprint = request.Fingerprint
	f.saved = &store.VaultCloseReceipt{
		ID: request.OperationID, AuditID: "32837c75-85a9-4d70-8cae-2489fcac09b0", RequestID: request.RequestID, ClosedAt: at,
		Reason: request.Reason, TicketID: request.TicketID,
		Intent: store.VaultIntent{
			ID: request.IntentID, Address: request.Address, Kind: "secret", ItemID: "ise-00000000000000001",
			Action: "update", Version: 9007199254740993, State: store.VaultIntentClosed,
			Nonce: "sensitive-nonce", Path: "sensitive-path", Keys: []string{"sensitive-key"},
			Actor: store.Creator{SubjectID: "user:original-actor"}, RequestID: request.RequestID,
			AuditID: "32837c75-85a9-4d70-8cae-2489fcac09b0", CommittedAt: at,
		},
	}
	return f.saved, nil
}

func (f *maintenanceFixture) service(t *testing.T, active string) *VaultMaintenance {
	t.Helper()
	keys, err := vaultinput.NewKeyRing(active, map[string][]byte{
		"old": bytes.Repeat([]byte{'a'}, 32), "new": bytes.Repeat([]byte{'b'}, 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewVaultMaintenance(f, f, f, f, keys)
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func TestVaultMaintenanceAdmission(t *testing.T) {
	t.Run("invalid server request ID", func(t *testing.T) {
		f := newMaintenanceFixture(t)
		got, err := f.service(t, "old").CloseIntent(t.Context(), maintenanceTestBearer, "request-a", maintenanceTestInput)
		if got != nil || status.Code(err) != codes.Internal || len(f.calls) != 0 {
			t.Fatalf("calls %v and response %v / %v", f.calls, got, err)
		}
	})
	down := errors.New("dependency unavailable")
	for _, scenario := range []struct {
		name      string
		configure func(*maintenanceFixture, *VaultIntentCloseInput)
		code      codes.Code
		calls     []string
	}{
		{"bad reason", func(_ *maintenanceFixture, in *VaultIntentCloseInput) { in.Reason = "force" }, codes.InvalidArgument, nil},
		{"bad intent", func(_ *maintenanceFixture, in *VaultIntentCloseInput) { in.IntentID = "different-kind" }, codes.InvalidArgument, nil},
		{"bad ticket", func(_ *maintenanceFixture, in *VaultIntentCloseInput) { in.TicketID = "" }, codes.InvalidArgument, nil},
		{"bad key", func(_ *maintenanceFixture, in *VaultIntentCloseInput) { in.IdempotencyKey = "short" }, codes.InvalidArgument, nil},
		{"bad environment", func(_ *maintenanceFixture, in *VaultIntentCloseInput) { in.EnvironmentID = "" }, codes.InvalidArgument, nil},
		{"revoked operator", func(f *maintenanceFixture, _ *VaultIntentCloseInput) { f.authErr = access.ErrUnauthenticated }, codes.Unauthenticated, []string{"authenticate"}},
		{"operator expired", func(f *maintenanceFixture, _ *VaultIntentCloseInput) { f.actor.ExpiresAt = time.Now() }, codes.Unauthenticated, []string{"authenticate"}},
		{"invalid operator client", func(f *maintenanceFixture, _ *VaultIntentCloseInput) { f.actor.ClientID = "client id" }, codes.Unauthenticated, []string{"authenticate"}},
		{"missing maintenance admission", func(f *maintenanceFixture, _ *VaultIntentCloseInput) { f.contourErr = access.ErrUnauthenticated }, codes.Unauthenticated, []string{"authenticate", "maintenance"}},
		{"contour expired", func(f *maintenanceFixture, _ *VaultIntentCloseInput) { f.contourExpiry = time.Now() }, codes.Unauthenticated, []string{"authenticate", "maintenance"}},
		{"contour unavailable", func(f *maintenanceFixture, _ *VaultIntentCloseInput) { f.contourErr = down }, codes.Unavailable, []string{"authenticate", "maintenance"}},
		{"permission denied", func(f *maintenanceFixture, _ *VaultIntentCloseInput) { f.allowed = false }, codes.NotFound, []string{"authenticate", "maintenance", "kaname"}},
		{"kaname unavailable", func(f *maintenanceFixture, _ *VaultIntentCloseInput) { f.iamErr = down }, codes.Unavailable, []string{"authenticate", "maintenance", "kaname"}},
		{"wrong operator account", func(f *maintenanceFixture, _ *VaultIntentCloseInput) { f.actor.AccountID = "other" }, codes.NotFound, []string{"authenticate", "maintenance", "kaname", "environment"}},
		{"unconfirmed Environment", func(f *maintenanceFixture, _ *VaultIntentCloseInput) { f.env.Confirmed = false }, codes.NotFound, []string{"authenticate", "maintenance", "kaname", "environment"}},
		{"unregistered Environment", func(f *maintenanceFixture, _ *VaultIntentCloseInput) { f.registered = false }, codes.NotFound, []string{"authenticate", "maintenance", "kaname", "environment", "registration"}},
		{"committed original", func(f *maintenanceFixture, _ *VaultIntentCloseInput) { f.closeErr = store.ErrVaultIntentTerminal }, codes.FailedPrecondition, []string{"authenticate", "maintenance", "kaname", "environment", "registration", "close"}},
		{"WAL unavailable", func(f *maintenanceFixture, _ *VaultIntentCloseInput) { f.closeErr = store.ErrWALUnavailable }, codes.Unavailable, []string{"authenticate", "maintenance", "kaname", "environment", "registration", "close"}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			f := newMaintenanceFixture(t)
			input := maintenanceTestInput
			scenario.configure(f, &input)
			got, err := f.service(t, "old").CloseIntent(t.Context(), maintenanceTestBearer, maintenanceTestID, input)
			if got != nil || status.Code(err) != scenario.code || !slices.Equal(f.calls, scenario.calls) {
				t.Fatalf("calls %v and response %v / %v", f.calls, got, err)
			}
		})
	}
}

func TestVaultMaintenanceTerminalReceiptReplay(t *testing.T) {
	f := newMaintenanceFixture(t)
	first, err := f.service(t, "old").CloseIntent(t.Context(), maintenanceTestBearer, maintenanceTestID, maintenanceTestInput)
	if err != nil {
		t.Fatal(err)
	}
	if !first.GetDone() || first.GetId() != f.saved.ID || first.GetPrincipalId() != "operator" || first.GetPrincipalType() != "user" ||
		!first.GetCreatedAt().AsTime().Equal(f.saved.ClosedAt) || first.GetResponse() == nil {
		t.Fatalf("unexpected operation: %v", first)
	}
	var result ioriv1.VaultIntentCloseReceipt
	if err := first.GetResponse().UnmarshalTo(&result); err != nil {
		t.Fatal(err)
	}
	if result.GetIntentId() != maintenanceTestInput.IntentID || result.GetAuditId() != f.saved.AuditID ||
		result.GetVersion() != 9007199254740993 || result.GetResult() != "closed" ||
		result.GetAddress().GetEnvironmentId() != maintenanceTestInput.EnvironmentID {
		t.Fatalf("unexpected close result: %v", &result)
	}
	jsonReceipt, err := protojson.Marshal(first)
	if err != nil || !bytes.Contains(jsonReceipt, []byte(`"version":"9007199254740993"`)) {
		t.Fatalf("JSON receipt lost the exact version: %s, %v", jsonReceipt, err)
	}
	wire, err := proto.Marshal(first)
	if err != nil || bytes.Contains(wire, []byte("sensitive-")) || bytes.Contains(wire, []byte("original-actor")) {
		t.Fatal("close receipt exposed private intent fields")
	}

	rotated := f.service(t, "new")
	f.requestID = "105addc6-ceaf-4749-9198-c619110e5d3d"
	retry, err := rotated.CloseIntent(t.Context(), maintenanceTestBearer, f.requestID, maintenanceTestInput)
	if err != nil || !proto.Equal(first, retry) {
		t.Fatalf("changed receipt on replay: %v, %v", retry, err)
	}
	changed := maintenanceTestInput
	changed.Reason = "outcome_unverifiable"
	if got, err := rotated.CloseIntent(t.Context(), maintenanceTestBearer, f.requestID, changed); got != nil || status.Code(err) != codes.Aborted {
		t.Fatalf("changed replay input accepted: %v, %v", got, err)
	}
	f.allowed = false
	if got, err := rotated.CloseIntent(t.Context(), maintenanceTestBearer, f.requestID, maintenanceTestInput); got != nil || status.Code(err) != codes.NotFound {
		t.Fatalf("receipt survived revoked permission: %v, %v", got, err)
	}
}

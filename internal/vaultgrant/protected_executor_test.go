// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/validate"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const protectedFixtureJWT = "original-vault-audience-fixture"

func TestProtectedExecutorUsesBoundCredentialAndFreshSnapshot(t *testing.T) {
	for _, tc := range []struct {
		name    string
		purpose vaultkv.Purpose
	}{
		{"mutation", vaultkv.PurposeWrite},
		{"recover", vaultkv.PurposeRecover},
		{"read", vaultkv.PurposeRead},
		{"reference", vaultkv.PurposeReference},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProtectedExecutorFixture(t, tc.purpose)
			ctx, finish := f.bind()
			defer finish()
			reply, err := f.executor.Execute(ctx, f.operation)
			if err != nil || reply.StatusCode != http.StatusOK || !bytes.Equal(reply.Body, []byte("verified reply")) {
				t.Fatalf("execute = %d, %v with calls %v", reply.StatusCode, err, f.calls)
			}
			snapshot := "item"
			if tc.purpose == vaultkv.PurposeWrite || tc.purpose == vaultkv.PurposeRecover {
				snapshot = "intent"
			}
			want := []string{"primary", "vault", snapshot, "projection", "original", "primary", "registration", snapshot, "dispatch"}
			if !slices.Equal(f.calls, want) {
				t.Fatalf("unexpected authorization order: %v", f.calls)
			}
		})
	}
}

func TestProtectedExecutorClosesBeforeDispatchOnChangedAuthority(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*protectedExecutorFixture)
		want   error
	}{
		{"unconfirmed WAL", func(f *protectedExecutorFixture) { f.snapshotErr = store.ErrWALAuthorityUnavailable }, vaultkv.ErrUnavailable},
		{"revoked primary token", func(f *protectedExecutorFixture) {
			f.onProjection = func() { f.primaryErr = access.ErrUnauthenticated }
		}, access.ErrUnauthenticated},
		{"revoked Vault token", func(f *protectedExecutorFixture) { f.vaultErr = access.ErrUnauthenticated }, access.ErrUnauthenticated},
		{"unconfirmed projection", func(f *protectedExecutorFixture) { f.projectionErr = errors.New("projection unavailable") }, vaultkv.ErrUnavailable},
		{"intent closed during readback", func(f *protectedExecutorFixture) {
			f.onProjection = func() { f.pending.State = store.VaultIntentClosed }
		}, vaultkv.ErrUnavailable},
		{"changed durable keys", func(f *protectedExecutorFixture) {
			f.onProjection = func() { f.pending.Pending.Keys = []string{"different_key"} }
		}, vaultkv.ErrUnavailable},
		{"same keys and different value", func(f *protectedExecutorFixture) {
			f.operation.Body = bytes.ReplaceAll(f.operation.Body, []byte("synthetic-value"), []byte("different-value"))
		}, vaultkv.ErrUnavailable},
		{"missing retained key", func(f *protectedExecutorFixture) {
			f.pending.Fingerprint.KeyID = "unavailable-key"
		}, vaultkv.ErrUnavailable},
		{"unsupported rule", func(f *protectedExecutorFixture) {
			f.pending.Fingerprint.RuleVersion++
		}, vaultkv.ErrUnavailable},
		{"registration withdrawn", func(f *protectedExecutorFixture) {
			f.onProjection = func() { f.registered = false }
		}, vaultkv.ErrPermissionDenied},
		{"substituted original bytes", func(f *protectedExecutorFixture) { f.original = "other-fixture" }, vaultkv.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProtectedExecutorFixture(t, vaultkv.PurposeWrite)
			ctx, finish := f.bind()
			defer finish()
			tc.change(f)
			reply, err := f.executor.Execute(ctx, f.operation)
			if !errors.Is(err, tc.want) || reply.StatusCode != 0 || len(reply.Body) != 0 || slices.Contains(f.calls, "dispatch") {
				t.Fatalf("unexpected outcome: %#v, %v, calls %v", reply, err, f.calls)
			}
		})
	}
}

func TestProtectedExecutorReportsPendingACLOnlyBeforeHumanConfigDispatch(t *testing.T) {
	for _, tc := range []struct {
		purpose vaultkv.Purpose
		want    error
	}{
		{vaultkv.PurposeRead, vaultkv.ErrConfigACLNotApplied},
		{vaultkv.PurposeReference, vaultkv.ErrUnavailable},
		{vaultkv.PurposeWrite, vaultkv.ErrUnavailable},
		{vaultkv.PurposeRecover, vaultkv.ErrUnavailable},
	} {
		t.Run(string(tc.purpose), func(t *testing.T) {
			f := newProtectedExecutorFixture(t, tc.purpose)
			f.projectionErr = vaultkv.ErrConfigACLNotApplied
			ctx, finish := f.bind()
			defer finish()
			reply, err := f.executor.Execute(ctx, f.operation)
			if err != tc.want || reply.StatusCode != 0 || len(reply.Body) != 0 ||
				slices.Contains(f.calls, "original") || slices.Contains(f.calls, "dispatch") {
				t.Fatalf("pending ACL: %+v, %v, calls %v", reply, err, f.calls)
			}
		})
	}
}

func TestProtectedExecutorCredentialBindingRejectsSubstitutionAndCancellation(t *testing.T) {
	t.Run("foreign client rejected during binding", func(t *testing.T) {
		f := newProtectedExecutorFixture(t, vaultkv.PurposeWrite)
		f.proof.token.Actor.ClientID = "unapproved"
		ctx, finish, err := f.executor.BindCredential(t.Context(), f.operation.Request.Access.Actor, protectedFixtureJWT)
		if !errors.Is(err, access.ErrUnauthenticated) || ctx != nil || finish != nil ||
			!slices.Equal(f.calls, []string{"primary", "vault"}) {
			t.Fatalf("foreign credential binding was not rejected: %v, calls %v", err, f.calls)
		}
	})
	t.Run("bound primary cannot be changed", func(t *testing.T) {
		f := newProtectedExecutorFixture(t, vaultkv.PurposeWrite)
		ctx, finish := f.bind()
		defer finish()
		other := f.operation
		other.Request.Access.Actor.ClientID = "unapproved"
		if _, err := f.executor.Execute(ctx, other); !errors.Is(err, access.ErrUnauthenticated) {
			t.Fatalf("substituted primary returned %v", err)
		}
		if !slices.Equal(f.calls, []string{"primary", "vault"}) {
			t.Fatalf("different actor reached an authority: %v", f.calls)
		}
	})
	t.Run("detached context cannot revive binding", func(t *testing.T) {
		f := newProtectedExecutorFixture(t, vaultkv.PurposeWrite)
		ctx, finish := f.bind()
		finish()
		if _, err := f.executor.Execute(context.WithoutCancel(ctx), f.operation); !errors.Is(err, vaultkv.ErrUnavailable) {
			t.Fatalf("cancelled credential returned %v", err)
		}
		if !slices.Equal(f.calls, []string{"primary", "vault"}) {
			t.Fatalf("cancelled credential reached an authority: %v", f.calls)
		}
	})
	t.Run("completed route after cancellation returns no values", func(t *testing.T) {
		f := newProtectedExecutorFixture(t, vaultkv.PurposeRead)
		ctx, finish := f.bind()
		defer finish()
		f.onDispatch = finish
		if reply, err := f.executor.Execute(ctx, f.operation); !errors.Is(err, vaultkv.ErrUnavailable) || len(reply.Body) != 0 {
			t.Fatalf("late success escaped cancellation: %#v, %v", reply, err)
		}
	})
}

func TestProtectedWriteFingerprintUsesOriginalInputShape(t *testing.T) {
	f := newProtectedExecutorFixture(t, vaultkv.PurposeWrite)
	item := f.pending.Pending
	for _, tc := range []struct {
		name      string
		rpc       string
		input     vaultinput.Input
		allocated int64
		retire    bool
	}{
		{"create with omitted name", ioriv1.ConfigService_Create_FullMethodName, vaultinput.Input{
			Kind: "config", Operation: "create", TargetID: item.Address.EnvironmentID,
			Values: map[string]string{"key": "synthetic-value"},
		}, 1, false},
		{"create with explicit name", ioriv1.ConfigService_Create_FullMethodName, vaultinput.Input{
			Kind: "config", Operation: "create", TargetID: item.Address.EnvironmentID, Name: "vault-config",
			Values: map[string]string{"key": "synthetic-value"},
		}, 1, false},
		{"delete retains only the marker", ioriv1.ConfigService_Delete_FullMethodName, vaultinput.Input{
			Kind: "config", Operation: "delete", TargetID: item.ItemID, ExpectedVersion: 5,
		}, 5, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := f.proof.write(t, vaultkv.KindConfig, tc.rpc, tc.input.ExpectedVersion, tc.allocated, tc.retire)
			if err := body.ValidateBody(); err != nil {
				t.Fatal(err)
			}
			pending := *item
			pending.Action = tc.input.Operation
			pending.ExpectedVersion = tc.input.ExpectedVersion
			pending.Name = validate.NameOrDefault(tc.input.Name, pending.ItemID)
			digest := protectedExecutorOriginalDigest(t, tc.input)
			pending.Keys = digest.Keys
			intent := store.VaultGrantIntent{Pending: &pending, Fingerprint: executorTestFingerprint(digest)}
			if !matchesProtectedWrite(f.executor.keys, intent, body.Body) {
				t.Fatal("existing intent did not authenticate the original body after rotation")
			}
			if tc.input.Name != "" {
				pending.Name = "other-vault-config"
			} else if pending.Action == "create" {
				pending.Address.EnvironmentID = "ien-0123456789abcdefg"
			} else {
				pending.ExpectedVersion++
			}
			if matchesProtectedWrite(f.executor.keys, intent, body.Body) {
				t.Fatal("different original input matched the persisted fingerprint")
			}
		})
	}
}

func protectedExecutorOriginalDigest(t *testing.T, input vaultinput.Input) vaultinput.Digest {
	t.Helper()
	ring, err := vaultinput.NewKeyRing("retained", map[string][]byte{"retained": bytes.Repeat([]byte{1}, sha256.Size)})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := ring.Digest(input)
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

func executorTestFingerprint(digest vaultinput.Digest) store.VaultFingerprint {
	return store.VaultFingerprint{RuleVersion: digest.RuleVersion, KeyID: digest.KeyID, MAC: digest.MAC}
}

type protectedExecutorFixture struct {
	t                   *testing.T
	executor            *ProtectedExecutor
	proof               protectedProofFixture
	operation           vaultkv.ProtectedOperation
	pending             store.VaultGrantIntent
	item                store.VaultItem
	calls               []string
	original            string
	registered          bool
	primaryErr          error
	vaultErr            error
	snapshotErr         error
	deniedHumanRelation string
	humanReadDecisions  []Authorization
	projectionErr       error
	onProjection        func()
	onDispatch          func()
}

func newProtectedExecutorFixture(t *testing.T, purpose vaultkv.Purpose) *protectedExecutorFixture {
	t.Helper()
	proof := newProtectedProofFixture(t)
	now := time.Now().UTC().Truncate(time.Millisecond)
	proof.request.Access.Actor.ExpiresAt = now.Truncate(time.Second).Add(30 * time.Second)
	proof.token.Actor.ExpiresAt = now.Truncate(time.Second).Add(2 * time.Second)
	proof.token.Digest = sha256.Sum256([]byte(protectedFixtureJWT))
	proof.request.StartedAt, proof.request.Deadline = now, now.Add(vaultkv.MaxOperationTime)

	op := vaultkv.ProtectedOperation{Request: proof.request}
	switch purpose {
	case vaultkv.PurposeWrite, vaultkv.PurposeRecover:
		op = proof.write(t, vaultkv.KindConfig, ioriv1.ConfigService_Update_FullMethodName, 5, 9, false)
		if purpose == vaultkv.PurposeRecover {
			op.Request.Purpose, op.Request.Operation, op.Body = purpose, vaultkv.OperationSubkeysRead, nil
		}
	case vaultkv.PurposeReference:
		op.Request.Access.RPC = ioriv1.EnvironmentService_ReplaceSpec_FullMethodName
		op.Request.Purpose, op.Request.Operation = purpose, vaultkv.OperationSubkeysRead
	}
	scope, err := Derive(op.Request, proof.config.Profile)
	if err != nil {
		t.Fatal(err)
	}
	address := scopeAddress(scope)
	digest := protectedExecutorOriginalDigest(t, vaultinput.Input{
		Kind: scope.Kind, Operation: "update", TargetID: scope.ResourceID,
		ExpectedVersion: 5, Values: map[string]string{"key": "synthetic-value"},
	})
	f := &protectedExecutorFixture{
		t: t, proof: proof, operation: op, original: protectedFixtureJWT, registered: true,
		item: store.VaultItem{Address: address, Kind: scope.Kind, ID: scope.ResourceID,
			Path: scope.VaultPath, SourceVersion: scope.RegistrationSourceVersion, Version: op.Request.Target.Version},
		pending: store.VaultGrantIntent{State: store.VaultIntentPending, RegistrationSourceVersion: scope.RegistrationSourceVersion,
			Fingerprint: executorTestFingerprint(digest),
			Pending: &store.VaultIntent{State: store.VaultIntentPending, Address: address, Kind: scope.Kind, ID: scope.IntentID,
				ItemID: scope.ResourceID, Path: scope.VaultPath, Action: "update",
				Version: op.Request.Target.Version, ExpectedVersion: op.Request.Access.ExpectedVersion, Keys: []string{"key"},
				OwnerAccountID: address.AccountID, Actor: store.Creator{
					SubjectID: scope.SubjectID, SubjectKind: "user", ClientID: op.Request.Access.Actor.ClientID,
				}, Nonce: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 16)),
			},
		},
	}
	keys, err := vaultinput.NewKeyRing("current", map[string][]byte{
		"current": bytes.Repeat([]byte{2}, sha256.Size), "retained": bytes.Repeat([]byte{1}, sha256.Size),
	})
	if err != nil {
		t.Fatal(err)
	}
	f.executor, err = NewProtectedExecutor(ProtectedExecutorConfig{Keys: keys, ModelRevision: "1", ModelDigest: taggedSHA256([]byte("model"))},
		executorTestAuthority{f, "iori-api"}, executorTestAuthority{f, proof.token.Audience}, f, f, f, proof.signer, f)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *protectedExecutorFixture) bind() (context.Context, context.CancelFunc) {
	f.t.Helper()
	ctx, finish, err := f.executor.BindCredential(f.t.Context(), f.operation.Request.Access.Actor, protectedFixtureJWT)
	if err != nil {
		f.t.Fatal(err)
	}
	if deadline, ok := ctx.Deadline(); !ok || !deadline.Equal(f.proof.token.Actor.ExpiresAt) {
		f.t.Fatalf("bound request deadline = %v, want Vault actor expiry %v", deadline, f.proof.token.Actor.ExpiresAt)
	}
	return ctx, finish
}

type executorTestAuthority struct {
	f        *protectedExecutorFixture
	audience string
}

func (a executorTestAuthority) Audience() string { return a.audience }
func (a executorTestAuthority) Issuer() string   { return a.f.proof.token.Issuer }

func (a executorTestAuthority) Revalidate(_ context.Context, actor access.Actor) error {
	f := a.f
	f.calls = append(f.calls, "primary")
	if actor != f.operation.Request.Access.Actor || a.audience != "iori-api" {
		f.t.Fatal("wrong original Iori actor at revalidation")
	}
	return f.primaryErr
}

func (a executorTestAuthority) Check(_ context.Context, actor access.Actor, object, relation string) (bool, error) {
	f := a.f
	if actor != f.operation.Request.Access.Actor || a.audience != "iori-api" {
		f.t.Fatal("wrong actor for the exact human read grant")
	}
	f.calls = append(f.calls, "human-grant")
	f.humanReadDecisions = append(f.humanReadDecisions, Authorization{Object: object, Relation: relation})
	return f.deniedHumanRelation != relation, nil
}

func (a executorTestAuthority) Authenticate(_ context.Context, bearer string) (access.Actor, error) {
	f := a.f
	f.calls = append(f.calls, "vault")
	if bearer != protectedFixtureJWT || a.audience != f.proof.token.Audience {
		f.t.Fatal("wrong Vault credential or audience")
	}
	return f.proof.token.Actor, nil
}

func (a executorTestAuthority) WithOriginalCredential(ctx context.Context, actor access.Actor, digest [sha256.Size]byte,
	preflight func(context.Context) error, use func(context.Context, []byte) error,
) error {
	f := a.f
	f.calls = append(f.calls, "original")
	if actor != f.proof.token.Actor || digest != f.proof.token.Digest || a.audience != f.proof.token.Audience {
		f.t.Fatal("wrong Vault credential capability at dispatch")
	}
	if f.vaultErr != nil {
		return f.vaultErr
	}
	if err := preflight(ctx); err != nil {
		return err
	}
	return use(ctx, []byte(f.original))
}

func (f *protectedExecutorFixture) ReadVaultGrantIntent(_ context.Context, address store.Address, kind, id, intent string) (store.VaultGrantIntent, error) {
	f.calls = append(f.calls, "intent")
	if address != f.pending.Pending.Address || kind != f.pending.Pending.Kind ||
		id != f.pending.Pending.ItemID || intent != f.pending.Pending.ID {
		f.t.Fatal("read did not select the exact durable intent")
	}
	return f.pending, f.snapshotErr
}

func (f *protectedExecutorFixture) ReadVaultGrantItem(_ context.Context, address store.Address, kind, id string, version int64) (*store.VaultItem, error) {
	f.calls = append(f.calls, "item")
	if f.operation.Request.Purpose == vaultkv.PurposeRead {
		if version != 0 {
			f.t.Fatal("Config read did not select current published version")
		}
	} else if version != f.item.Version {
		f.t.Fatal("reference check did not select the declared version")
	}
	if address != f.item.Address || kind != f.item.Kind || id != f.item.ID {
		f.t.Fatal("read did not select the exact published object")
	}
	return &f.item, f.snapshotErr
}

func (f *protectedExecutorFixture) CheckRegistration(_ context.Context, query RegistrationQuery) (RegistrationFact, error) {
	f.calls = append(f.calls, "registration")
	if query.Address != f.item.Address || query.Object != "iori_config:"+f.item.ID ||
		query.SourceVersion != f.item.SourceVersion || query.ModelRevision != f.executor.modelRevision || query.ModelDigest != f.executor.modelDigest {
		f.t.Fatal("registration check did not select the exact resource, source version and model")
	}
	return RegistrationFact{Query: query, ModelRevision: query.ModelRevision, ModelDigest: query.ModelDigest, Registered: f.registered}, nil
}

func (f *protectedExecutorFixture) ReadApplied(_ context.Context, scope Scope, digest string) (AppliedProjection, error) {
	f.calls = append(f.calls, "projection")
	if scope.ClientID != f.proof.token.Actor.ClientID || scope.SubjectID != f.proof.token.Actor.SubjectID ||
		scope.AttemptID != f.operation.Request.AttemptID || scope.VaultPath != f.operation.Request.Path ||
		!sha256Tag.MatchString(digest) || digest == taggedSHA256(f.operation.Body) {
		f.t.Fatal("projection scope or non-secret request digest is wrong")
	}
	if f.onProjection != nil {
		f.onProjection()
	}
	return f.proof.projection, f.projectionErr
}

func (f *protectedExecutorFixture) Dispatch(ctx context.Context, op vaultkv.ProtectedOperation, proof string, original []byte) (vaultkv.ProtectedResponse, error) {
	f.calls = append(f.calls, "dispatch")
	if string(original) != protectedFixtureJWT {
		f.t.Fatal("dispatcher did not receive original Vault JWT")
	}
	deadline, ok := ctx.Deadline()
	if !ok || !op.Request.Deadline.Equal(deadline) || !deadline.Equal(f.proof.token.Actor.ExpiresAt) {
		f.t.Fatal("deadline was not bounded by the exact earliest credential expiry")
	}
	route, err := vaultkv.CanonicalRoute(op.Request)
	if err != nil {
		f.t.Fatal(err)
	}
	observed := ProtectedProofRequest{Route: route, Namespace: op.Request.Endpoint.Namespace, Body: op.Body}
	verified, err := f.proof.verifier.Verify(time.Now(), proof, f.proof.token, observed)
	if err != nil || verified.Projection != f.proof.projection ||
		verified.Scope.AttemptID != f.operation.Request.AttemptID || !verified.ExpiresAt.Equal(deadline) {
		f.t.Fatalf("dispatch got invalid proof: %v", err)
	}
	if f.onDispatch != nil {
		f.onDispatch()
	}
	return vaultkv.ProtectedResponse{StatusCode: http.StatusOK, Body: []byte("verified reply")}, nil
}

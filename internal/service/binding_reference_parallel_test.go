// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"slices"
	"testing"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	parallelBindingSecret = "ise-00000000000000001"
	parallelBindingConfig = "icf-00000000000000001"
	parallelBindingRPC    = ioriv1.EnvironmentService_ReplaceSpec_FullMethodName
)

func TestStoredVaultBindingChecksOverlap(t *testing.T) {
	for _, tc := range []struct {
		name      string
		secretOK  bool
		configOK  bool
		configErr error
		want      codes.Code
		wantField string
	}{
		{name: "both available", secretOK: true, configOK: true, want: codes.OK},
		{name: "earliest unavailable", want: codes.FailedPrecondition, wantField: "/spec/components/0/bindings/0"},
		{name: "later unavailable", secretOK: true, want: codes.FailedPrecondition, wantField: "/spec/components/0/bindings/1"},
		{name: "uncertain later result", secretOK: true, configErr: vaultkv.ErrUnavailable, want: codes.Unavailable},
		{name: "authentication takes precedence", configErr: access.ErrUnauthenticated, want: codes.Unauthenticated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			secretEntered := make(chan struct{})
			configEntered := make(chan struct{})
			releaseSecret := make(chan struct{})
			f := &parallelBindingFixture{
				hasKey: func(ctx context.Context, target vaultkv.Target) (bool, error) {
					switch target.Kind {
					case vaultkv.KindSecret:
						close(secretEntered)
						select {
						case <-releaseSecret:
							return tc.secretOK, nil
						case <-ctx.Done():
							return false, ctx.Err()
						}
					case vaultkv.KindConfig:
						close(configEntered)
						return tc.configOK, tc.configErr
					default:
						return false, vaultkv.ErrInvalid
					}
				},
			}
			done := make(chan error, 1)
			go func() { done <- f.run(ctx) }()
			// Config must reach Vault while the earlier Secret is still blocked.
			for _, entered := range []<-chan struct{}{secretEntered, configEntered} {
				select {
				case <-entered:
				case <-ctx.Done():
					t.Fatal("independent references did not overlap")
				}
			}
			close(releaseSecret)
			select {
			case err := <-done:
				assertParallelBindingError(t, err, tc.want, tc.wantField)
			case <-ctx.Done():
				t.Fatal("reference validation did not finish")
			}
		})
	}
}

func TestStoredVaultBindingChecksStopAtPermissionDenial(t *testing.T) {
	for _, tc := range []struct {
		name, deny, field string
		wantReads         []string
	}{
		{name: "first denied", deny: "v_usesecret", field: "/spec/components/0/bindings/0"},
		{name: "second denied", deny: "v_useconfig", field: "/spec/components/0/bindings/1",
			wantReads: []string{parallelBindingSecret}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &parallelBindingFixture{
				deny: tc.deny, reads: make(chan string, 2),
				hasKey: func(context.Context, vaultkv.Target) (bool, error) { return true, nil },
			}
			err := f.run(t.Context())
			assertParallelBindingError(t, err, codes.FailedPrecondition, tc.field)
			close(f.reads)
			var reads []string
			for id := range f.reads {
				reads = append(reads, id)
			}
			if !slices.Equal(reads, tc.wantReads) {
				t.Fatalf("metadata reads = %v, want %v", reads, tc.wantReads)
			}
		})
	}
}

func assertParallelBindingError(t *testing.T, err error, want codes.Code, field string) {
	t.Helper()
	if status.Code(err) != want {
		t.Fatalf("validation returned %v, want %s", err, want)
	}
	if field == "" {
		return
	}
	for _, detail := range status.Convert(err).Details() {
		bad, ok := detail.(*errdetails.BadRequest)
		if ok && len(bad.GetFieldViolations()) == 1 &&
			bad.GetFieldViolations()[0].GetField() == field && bad.GetFieldViolations()[0].GetReason() == "NOT_AVAILABLE" {
			return
		}
	}
	t.Fatalf("validation did not return the exact unavailable input field %s: %v", field, err)
}

type parallelBindingFixture struct {
	access.Authority
	VaultRepository
	VaultTransport
	deny   string
	reads  chan string
	hasKey func(context.Context, vaultkv.Target) (bool, error)
}

func (f *parallelBindingFixture) run(ctx context.Context) error {
	svc := &Service{authority: f, vault: &vaultResources{repo: f, transport: f, registration: f}}
	spec := &ioriv1.ApplicationSpec{Components: []*ioriv1.ComponentSpec{{ComponentId: "app",
		Bindings: []*ioriv1.EnvBinding{
			{Kind: "secret", EnvName: "Z_TOKEN", Ref: &ioriv1.ExternalRef{Id: parallelBindingSecret, Version: "1"}, Key: "TOKEN"},
			{Kind: "config", EnvName: "A_SETTING", Ref: &ioriv1.ExternalRef{Id: parallelBindingConfig, Version: "1"}, Key: "TOKEN"},
		}}}}
	address := store.Address{AccountID: "account", ProjectID: "project",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}
	actor := access.Actor{SubjectID: "user:author", ClientID: "portal", AccountID: address.AccountID}
	return svc.checkBindingReferences(ctx, actor, address, spec, parallelBindingRPC, "/spec")
}

func (f *parallelBindingFixture) Check(_ context.Context, _ access.Actor, _, relation string) (bool, error) {
	return relation != f.deny, nil
}

func (f *parallelBindingFixture) ReadVaultItem(_ context.Context, address store.Address, kind, id string, version int64) (*store.VaultItem, error) {
	if f.reads != nil {
		f.reads <- id
	}
	path, err := f.Path(vaultTarget(address, kind, id, version))
	return &store.VaultItem{
		Address: address, Kind: kind, ID: id, Version: version, Path: path, Keys: []string{"TOKEN"},
		SourceVersion: "2026-12-16T00:00:00Z",
	}, err
}

func (*parallelBindingFixture) CheckVaultRegistration(_ context.Context, query VaultRegistrationQuery) (VaultRegistrationQuery, VaultRegistrationState, error) {
	return query, VaultRegistered, nil
}

func (*parallelBindingFixture) Path(target vaultkv.Target) (string, error) {
	return new(vaultkv.Client).Path(target)
}

func (f *parallelBindingFixture) HasKey(ctx context.Context, actor vaultkv.Access, target vaultkv.Target, key string) (bool, error) {
	if actor.RPC != parallelBindingRPC || actor.Actor.SubjectID != "user:author" || actor.RegistrationSourceVersion.IsZero() || key != "TOKEN" {
		return false, vaultkv.ErrInvalid
	}
	return f.hasKey(ctx, target)
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestStorageErrorKeepsSQLDetailsInternal(t *testing.T) {
	database := &pgconn.PgError{Code: "53100", Message: "test storage detail"}
	result := storageError(fmt.Errorf("operation failed: %w", database))
	if apierror.SourceOf(result) != apierror.SourceStorageCapacity || !errors.Is(result, database) {
		t.Fatal("storage capacity attribution and its cause must be preserved internally")
	}
	for _, tc := range []struct {
		name      string
		err, want error
	}{
		{"database capacity", database, apierror.Dependency()},
		{"foreign gRPC status", status.Error(codes.NotFound, database.Error()), apierror.Dependency()},
		{"classified error", fmt.Errorf("%s: %w", database, apierror.NotFound()), apierror.NotFound()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, want := status.Convert(storageError(tc.err)), status.Convert(tc.want)
			details := got.Details()
			if got.Code() != want.Code() || got.Message() != want.Message() || len(details) != 1 {
				t.Fatalf("got %v, want %v", got.Proto(), want.Proto())
			}
			info, ok := details[0].(*errdetails.ErrorInfo)
			if !ok || !proto.Equal(info, want.Details()[0].(*errdetails.ErrorInfo)) {
				t.Fatalf("unexpected error detail %v", details[0])
			}
		})
	}
}

type imageRepositoryAuthority struct {
	access.Authority
	check func(context.Context, access.Actor, string, string) (bool, error)
}

func (a imageRepositoryAuthority) Check(ctx context.Context, actor access.Actor, object, relation string) (bool, error) {
	return a.check(ctx, actor, object, relation)
}

type imageRepositoryManifestChecker func(context.Context, store.Environment, *ioriv1.ApplicationSpec) (string, time.Time, error)

func (check imageRepositoryManifestChecker) CheckWithEvidence(ctx context.Context, env store.Environment, input *ioriv1.ApplicationSpec) (string, time.Time, error) {
	return check(ctx, env, input)
}

func TestValidateAndReplaceCheckImageRepositoryBeforeReadingOCI(t *testing.T) {
	address := store.Address{
		AccountID: "accprbv5jvykjckn7ksf", ProjectID: "prj74d6nw9rbrbqec637",
		ApplicationID: "iap-exqsn11xvtzpf1976", EnvironmentID: "ien-n1d4r1vp5hfmp33h8",
	}
	repository := "iori/apps/" + address.AccountID + "--" + address.ApplicationID
	otherAccountRepository := "iori/apps/acc1123456789abcdefg--" + address.ApplicationID
	const externalRepository = "external/team"
	actor := access.Actor{SubjectID: "service_account:build", ClientID: "pipeline", AccountID: address.AccountID}
	for _, tc := range []struct {
		name        string
		repos       []string
		allowed     bool
		accessError error
		wantCode    codes.Code
		wantChecks  int
		wantOCI     int
	}{
		{name: "scoped allow, one decision for both images", repos: []string{repository, repository}, allowed: true, wantChecks: 1, wantOCI: 1},
		{name: "own repository then external", repos: []string{repository, externalRepository}, allowed: true, wantChecks: 1, wantOCI: 1},
		{name: "external then own repository", repos: []string{externalRepository, repository}, allowed: true, wantChecks: 1, wantOCI: 1},
		{name: "revoked scope", repos: []string{repository}, wantCode: codes.PermissionDenied, wantChecks: 1},
		{name: "wrong application in another component", repos: []string{repository, repository + "-other"}, allowed: true, wantCode: codes.PermissionDenied},
		{name: "same application ID in another account", repos: []string{repository, otherAccountRepository}, allowed: true, wantCode: codes.PermissionDenied},
		{name: "former project-bearing path", repos: []string{"iori/apps/" + address.AccountID + "/" + address.ProjectID + "/" + address.ApplicationID}, allowed: true, wantCode: codes.PermissionDenied},
		{name: "authority unavailable", repos: []string{repository}, accessError: access.ErrUnavailable, wantCode: codes.Unavailable, wantChecks: 1},
		{name: "credential revoked", repos: []string{repository}, accessError: access.ErrUnauthenticated, wantCode: codes.Unauthenticated, wantChecks: 1},
		{name: "separately configured repository", repos: []string{externalRepository}, wantOCI: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, rpc := range []string{ioriv1.EnvironmentService_ValidateSpec_FullMethodName, ioriv1.EnvironmentService_ReplaceSpec_FullMethodName} {
				t.Run(rpc, func(t *testing.T) {
					ctx := t.Context()
					env := store.Environment{Address: address}
					input := &ioriv1.ApplicationSpec{}
					for _, repo := range tc.repos {
						input.Components = append(input.Components, &ioriv1.ComponentSpec{Image: "registry.example.com/" + repo + "@sha256:" + strings.Repeat("a", 64)})
					}
					var checks, manifestReads int
					service := Service{
						authority: imageRepositoryAuthority{check: func(gotCtx context.Context, gotActor access.Actor, object, relation string) (bool, error) {
							checks++
							if gotCtx != ctx || gotActor != actor || object != "iori_application:"+address.ApplicationID || relation != "v_useimagerepository" {
								t.Fatalf("unexpected authorization: %q %q", object, relation)
							}
							return tc.allowed, tc.accessError
						}},
						manifests: imageRepositoryManifestChecker(func(_ context.Context, target store.Environment, candidate *ioriv1.ApplicationSpec) (string, time.Time, error) {
							manifestReads++
							if checks != tc.wantChecks || target.Address != address || candidate != input {
								t.Fatal("manifest read preceded authorization or changed scope")
							}
							return "", time.Time{}, nil
						}),
					}
					_, err := service.validateSpecReferences(ctx, actor, env, input, input, rpc, "/spec")
					if status.Code(err) != tc.wantCode || checks != tc.wantChecks || manifestReads != tc.wantOCI {
						t.Fatalf("result %v, checks %d and manifest reads %d; want %s, %d and %d", err, checks, manifestReads, tc.wantCode, tc.wantChecks, tc.wantOCI)
					}
				})
			}
		})
	}
}

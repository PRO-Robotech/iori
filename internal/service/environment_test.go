// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/apierror"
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

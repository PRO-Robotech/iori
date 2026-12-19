// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"errors"
	"strings"
	"testing"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
)

func TestTeamGrantTerminalErrorIsDifferentFromLostResponse(t *testing.T) {
	for _, tc := range []struct {
		code   codes.Code
		exit   int
		denied bool
	}{
		{codes.Aborted, 6, false}, {codes.Canceled, 1, false}, {codes.InvalidArgument, 2, false},
		{codes.ResourceExhausted, 10, false}, {codes.Unavailable, 10, false}, {codes.PermissionDenied, 4, true},
		{codes.Unauthenticated, 3, true}, {codes.DeadlineExceeded, 9, false}, {codes.Internal, 1, false},
	} {
		op := teamGrantTestOperation(t, true, true)
		op.Result = &operation.Operation_Error{Error: &statuspb.Status{Code: int32(tc.code), Message: "private text"}}
		binding, err := teamProjectGrantResult(op)
		if binding != nil || ExitCode(err) != tc.exit || errors.Is(err, ErrAmbiguous) || errors.Is(err, ErrNativeKanameRequestDenied) != tc.denied || strings.Contains(err.Error(), "private") {
			t.Errorf("unexpected terminal %s error %v", tc.code, err)
		}
	}
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"errors"
	"fmt"

	"google.golang.org/grpc/codes"
)

// Only use this for a verified, terminal Operation.error. A lost POST response
// may be ambiguous. A completed operation with a failure code is conclusive.
// Never forward the server's message or details, which can include an email.
func kanameOperationFailure(code codes.Code, action string, rejected, conflict error) error {
	if code < codes.Canceled || code > codes.Unauthenticated {
		return protocolError("invalid Kaname operation failure code")
	}
	if rejected == nil && (code == codes.Unauthenticated || code == codes.PermissionDenied) {
		rejected = ErrNativeKanameRequestDenied
	}
	exit := 1
	label := fmt.Sprintf("Kaname %s failed (%s)", action, code)
	switch code {
	case codes.InvalidArgument, codes.FailedPrecondition, codes.OutOfRange:
		exit = 2
	case codes.Unauthenticated:
		exit = 3
	case codes.PermissionDenied:
		exit = 4
	case codes.NotFound:
		exit = 5
	case codes.AlreadyExists, codes.Aborted:
		exit = 6
		if code == codes.AlreadyExists && conflict != nil {
			rejected = errors.Join(rejected, conflict)
			label = conflict.Error()
		}
	case codes.DeadlineExceeded:
		exit = 9
	case codes.ResourceExhausted, codes.Unavailable:
		exit = 10
	}
	return &requestError{message: label, code: exit, cause: rejected}
}

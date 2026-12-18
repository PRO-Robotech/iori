//go:build !linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
)

func openManagedHTTPSAudit(string) (func(context.Context, string, string, string) ([]byte, error), error) {
	return nil, errors.New("managed HTTPS requires the protected Kubernetes audit reader on Linux")
}

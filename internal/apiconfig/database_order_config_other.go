//go:build !linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"net/http"
)

func OpenConfiguredDatabaseWorkload(context.Context, string) (*http.Server, *http.Server, func(), error) {
	return nil, nil, nil, errors.New("native database workload delivery requires Linux")
}

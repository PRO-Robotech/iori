//go:build !linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"net/http"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func WithProxyIngressAPI(ctx context.Context) context.Context { return ctx }

func OpenConfiguredDatabaseWorkload(context.Context, string) (*http.Server, *http.Server, func(), error) {
	return nil, nil, nil, errors.New("native database workload delivery requires Linux")
}

func nativeDatabaseWriterDirectory(*dborderbridge.NativeOwner, dborderbridge.NativeOwnerConfig, NativeDatabaseProviderRuntime,
	dborderowner.DatabaseProviderProbe,
) (http.Handler, error) {
	return nil, errors.New("native database writer profiles require Linux")
}

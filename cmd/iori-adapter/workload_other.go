//go:build !linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"net/http"
)

func openWorkloadRoute(context.Context, string) (*http.Server, func(), error) {
	return nil, nil, errors.New("the protected OpenBao workload route requires Linux")
}

func openWorkloadDelivery(context.Context, string) (*http.Server, func(), error) {
	return nil, nil, errors.New("the protected workload delivery requires Linux")
}

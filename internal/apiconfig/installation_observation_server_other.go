// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package apiconfig

import (
	"context"
	"errors"
	"net/http"
)

func OpenInstallationObservation(context.Context, string) (*http.Server, *http.Server, func(), error) {
	return nil, nil, nil, errors.New("installation workload observation requires Linux")
}

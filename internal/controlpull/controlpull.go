// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package controlpull exchanges one job per private Unix stream between the API
// and a local controller. Each socket profile specifies which peers may connect.
package controlpull

import (
	"context"
	"errors"
	"time"
)

var (
	ErrConfiguration = errors.New("invalid local controller socket configuration")
	ErrClosed        = errors.New("local controller queue closed")
	ErrBusy          = errors.New("local controller queue full")
	ErrUnavailable   = errors.New("local controller exchange unavailable")
	ErrRemote        = errors.New("local controller operation failed")
	ErrUnsupported   = errors.New("local controller socket requires Linux")
)

// Confirm is an optional, one-shot callback scoped to an exchange. The API
// callback must honor cancellation, including before issuing a confirmation.
type Confirm func(context.Context, string, [32]byte) (string, time.Time, time.Time, error)

// Handler processes a job. If confirm is present, a successful result requires
// one successful call to confirm while Handler runs.
type Handler func(context.Context, []byte, Confirm) ([]byte, error)

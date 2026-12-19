//go:build !linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindpublisher

import (
	"context"
	"errors"
)

func verifyCarrierInput(context.Context, string) error {
	return errors.New("local carrier publication requires Linux")
}

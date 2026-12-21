//go:build !linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindpublisher

import (
	"context"
	"errors"

	v1 "github.com/google/go-containerregistry/pkg/v1"
)

func verifyCarrierInput(context.Context, string) error {
	return errors.New("local carrier publication requires Linux")
}

func loadNotesImage(context.Context, string, string, bool) (v1.Image, error) {
	return nil, errors.New("bundled Notes publication requires Linux")
}

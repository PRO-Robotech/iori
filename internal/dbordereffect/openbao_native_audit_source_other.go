//go:build !unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"os"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func openOpenBaoNativeAuditFile(string) (*os.File, error) {
	return nil, dborderowner.ErrUnavailable
}

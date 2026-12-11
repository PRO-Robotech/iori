//go:build !linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"os"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func publishCNPGQualificationFile(*os.File, string, []byte) error {
	return dborderowner.ErrUnavailable
}

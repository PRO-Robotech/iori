//go:build !linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"os"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func openOpenBaoAuditJournalMount() (*os.File, error) { return nil, dborderowner.ErrUnavailable }

//go:build !unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import "github.com/PRO-Robotech/iori/internal/dborderowner"

func readCNPGNativeAuditPrefix(string, int) ([]byte, error) {
	return nil, dborderowner.ErrUnavailable
}

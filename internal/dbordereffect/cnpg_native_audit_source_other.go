//go:build !unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"crypto/sha256"
	"os"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func readCNPGNativeAuditPrefix(string, int) ([]byte, error) {
	return nil, dborderowner.ErrUnavailable
}

func openCNPGNativeAuditFile(string) (*os.File, error) {
	return nil, dborderowner.ErrUnavailable
}

func cnpgAuditFileIdentity(*os.File) ([sha256.Size]byte, error) {
	return [sha256.Size]byte{}, dborderowner.ErrUnavailable
}

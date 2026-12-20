//go:build !unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import "errors"

func PrepareOpenBaoAudit() error {
	return errors.New("OpenBao audit storage requires Unix file protections")
}

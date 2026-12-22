//go:build !unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import "os"

func lockManagedHTTPSReceipt(*os.File, string, bool) (func(), error) {
	return nil, ErrManagedHTTPSReceipt
}

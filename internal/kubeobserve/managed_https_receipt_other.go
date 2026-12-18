//go:build !unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

func lockManagedHTTPSReceipt(string, string) (func(), error) {
	return nil, ErrManagedHTTPSReceipt
}

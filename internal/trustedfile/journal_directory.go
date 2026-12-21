// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package trustedfile

import "os"

// OpenPrivateDirectory uses the supplied opener to confirm the enrollment of
// path before checking ownership and permissions on the returned descriptor.
// The caller owns the descriptor only on success. Never retry by pathname.
func OpenPrivateDirectory(path string, open func(string) (*os.File, error)) (*os.File, error) {
	if open == nil {
		return nil, ErrUnsafe
	}
	dir, err := open(path)
	if err != nil || CheckPrivateDirectory(dir) != nil {
		if dir != nil {
			_ = dir.Close()
		}
		return nil, ErrUnsafe
	}
	return dir, nil
}

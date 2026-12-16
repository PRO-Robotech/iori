//go:build !linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformsecrets

import "errors"

func ServeKaname() error {
	return errors.New("the Kaname Agent entrypoint requires Linux")
}

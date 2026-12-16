// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package trustedfile

import "errors"

var ErrUnsafe = errors.New("cannot read the trusted Iori file")

// ErrExists reports that CreatePrivate did not replace an existing entry.
var ErrExists = errors.New("trusted Iori file already exists")

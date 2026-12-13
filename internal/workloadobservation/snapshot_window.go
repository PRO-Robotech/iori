// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import "time"

// SnapshotWindowLifetime is the native observer's limit after its first read.
const SnapshotWindowLifetime = 15 * time.Second

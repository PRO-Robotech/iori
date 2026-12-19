// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observabilityhttp

import "time"

// ValidReadWindow allows up to two one-second clock ticks of elapsed time
// after public admission, including the private HTTP handoff (budgeted at 1.5s).
// Reuse the original validator and keep the end at or before the actual time.
func ValidReadWindow(now time.Time, end int64, valid func(time.Time) bool) bool {
	const handoffSeconds = 2
	actual := now.Unix()
	return end <= actual && valid(time.Unix(max(actual-handoffSeconds, end), 0))
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package registrationversion handles exact registration timestamps at
// PostgreSQL precision. A change of one microsecond is a different version.
package registrationversion

import "time"

func Valid(stamp time.Time) bool {
	year := stamp.UTC().Year()
	return !stamp.IsZero() && year >= 1 && year <= 9999 && stamp.Nanosecond()%1000 == 0
}

func Parse(raw string) (time.Time, bool) {
	stamp, err := time.Parse(time.RFC3339Nano, raw)
	return stamp, err == nil && Valid(stamp) && Format(stamp) == raw
}

func Format(stamp time.Time) string {
	return stamp.UTC().Format(time.RFC3339Nano)
}

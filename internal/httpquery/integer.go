// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package httpquery parses scalar values in HTTP query parameters.
package httpquery

import "strconv"

// SinglePositiveInt64 parses a query parameter that must occur exactly once.
func SinglePositiveInt64(values []string) (int64, bool) {
	if len(values) != 1 {
		return 0, false
	}
	return PositiveInt64(values[0])
}

// PositiveInt64 parses a positive decimal int64 without signs or leading zeros.
func PositiveInt64(value string) (int64, bool) {
	number, err := strconv.ParseInt(value, 10, 64)
	if err != nil || number <= 0 || strconv.FormatInt(number, 10) != value {
		return 0, false
	}
	return number, true
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package databaseidentity

import (
	"strings"
	"testing"
	"time"
)

func TestSourceIDPreservesCanonicalRegistryIdentity(t *testing.T) {
	const want = "db-e22a81dab480a22775ec13a30f2c885c143255ab14fe596bbbd261795c4ba9b2"
	coordinates := [6]string{"installation", "account-1", "project-1", "iap-00000000000000001", "ien-00000000000000002", "postgres"}
	makeID := func(c [6]string) string { return SourceID(c[0], c[1], c[2], c[3], c[4], c[5]) }
	if got := makeID(coordinates); got != want || !ValidSourceID(got) {
		t.Fatalf("SourceID = %q, want %q", got, want)
	}
	for i, different := range []string{"other-installation", "account-2", "project-2", "iap-00000000000000003", "ien-00000000000000003", "another-postgres"} {
		changed := coordinates
		changed[i] = different
		if got := makeID(changed); got == want || !ValidSourceID(got) {
			t.Errorf("changing field %d did not yield a distinct canonical source: %q", i, got)
		}
		for _, invalid := range []string{"", coordinates[i] + "\x00another-field"} {
			changed[i] = invalid
			if got := makeID(changed); got != "" {
				t.Errorf("invalid field %d named a source: %q", i, got)
			}
		}
	}
	for _, raw := range []string{
		"", want[3:], "DB-" + want[3:], "db-" + strings.ToUpper(want[3:]), want[:len(want)-1], want + "0",
		want + "\n", " " + want, want[:len(want)-1] + "g", "db-" + strings.Repeat("ё", 64),
	} {
		if ValidSourceID(raw) {
			t.Errorf("accepted noncanonical source %q", raw)
		}
	}
}

func TestRegisteredVersionKeepsTheExactNativeMicrosecond(t *testing.T) {
	instant := time.Date(2026, 12, 4, 16, 12, 11, 234567000, time.FixedZone("UTC+3", 3*60*60))
	for _, tc := range []struct {
		stamp   time.Time
		version string
	}{
		{instant, "initial-1796389931234567"},
		{instant.Add(time.Microsecond), "initial-1796389931234568"},
		{time.UnixMicro(1), "initial-1"},
		{time.Date(9999, 12, 31, 23, 59, 59, 999999000, time.UTC), "initial-253402300799999999"},
	} {
		if got := RegisteredVersion(tc.stamp); got != tc.version {
			t.Errorf("RegisteredVersion(%v) = %q, want %q", tc.stamp, got, tc.version)
		}
		stamp, ok := RegistrationTime(tc.version)
		if !ok || stamp != tc.stamp.UTC() {
			t.Errorf("RegistrationTime(%q) = %v, %t", tc.version, stamp, ok)
		}
	}
	for _, invalid := range []time.Time{
		{}, time.UnixMicro(-1), time.UnixMicro(0), instant.Add(time.Nanosecond), time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC),
	} {
		if got := RegisteredVersion(invalid); got != "" {
			t.Errorf("invalid time %v produced version %q", invalid, got)
		}
	}
	for _, invalid := range []string{
		"", "initial", "initial-", "initial-0", "initial--1", "initial-+1", "initial-01", "initial-1 ", "initial-1.0",
		"initial-253402300800000000", "initial-9223372036854775807", "initial-9223372036854775808", instant.Format(time.RFC3339Nano),
	} {
		if stamp, ok := RegistrationTime(invalid); ok || !stamp.IsZero() {
			t.Errorf("invalid version %q resolved to %v, %t", invalid, stamp, ok)
		}
	}
}

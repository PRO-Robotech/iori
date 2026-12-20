// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package replaceoperation

import (
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
)

func TestReplaceOperationID(t *testing.T) {
	const key = "2b7c9765-31f2-4a75-ae88-46e193d32b1c"
	const env = "ien-0123456789abcdefg"
	const subject = "user:writer"
	const account = "account"
	const want = "iorchxrv772rgz01sz8d"
	if got := ID(env, subject, account, key); got != want || !ids.IsValid(got, "ior") {
		t.Fatalf("unexpected operation ID %q", got)
	}
	for _, got := range []string{
		ID("ien-1123456789abcdefg", subject, account, key),
		ID(env, "service_account:writer", account, key),
		ID(env, subject, "another-account", key),
		ID(env, subject, account, "3b7c9765-31f2-4a75-ae88-46e193d32b1c"),
	} {
		if got == want || !ids.IsValid(got, "ior") {
			t.Fatalf("operation ID did not bind its scope: %q", got)
		}
	}
	for _, got := range []string{
		ID(env, subject, "", key),
		ID(env, subject+"\x00", account, key),
		ID(env, subject, account, "arbitrary-original-api-key"),
		ID(env, subject, account, "2B7C9765-31F2-4A75-AE88-46E193D32B1C"),
		ID(env, subject, account, "2b7c9765-31f2-7a75-ae88-46e193d32b1c"),
	} {
		if got != "" {
			t.Fatalf("operation ID accepted unsupported input: %q", got)
		}
	}
}

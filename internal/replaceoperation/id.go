// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package replaceoperation defines the receipt ID shared by Iori and its CLI.
package replaceoperation

import (
	"crypto/sha256"
	"encoding/base32"
	"strings"

	"github.com/google/uuid"
)

var crockford = base32.NewEncoding("0123456789abcdefghjkmnpqrstvwxyz").WithPadding(base32.NoPadding)

// ID maps a canonical UUIDv4 key into a ReplaceSpec operation ID. Environment
// IDs are unique across Iori. The OAuth client is recorded on the operation,
// but an idempotent retry for the same subject can use another authorized
// client, so the client is outside this ID's scope.
func ID(environment, subject, ownerAccount, key string) string {
	parsed, err := uuid.Parse(key)
	if err != nil || parsed.String() != key || parsed.Version() != 4 || parsed.Variant() != uuid.RFC4122 ||
		environment == "" || subject == "" || ownerAccount == "" || strings.ContainsRune(environment+subject+ownerAccount, '\x00') {
		return ""
	}
	const domain = "iori/replace-spec-operation-id/v1"
	digest := sha256.Sum256([]byte(strings.Join([]string{domain, environment, subject, ownerAccount, key}, "\x00")))
	return "ior" + crockford.EncodeToString(digest[:11])[:17]
}

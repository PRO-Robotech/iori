// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformsecrets

// Mount is the dedicated OpenBao KV v2 mount for platform keys.
const Mount = "platform-secrets"

// Key identifies one platform key and its versioned storage path.
type Key string

const (
	IoriPreconditions            Key = "iori-preconditions"
	IoriCursors                  Key = "iori-cursors"
	IoriVaultDigests             Key = "iori-vault-digests"
	IoriCLISession               Key = "iori-cli-session"
	IoriGatewayBrowserSession    Key = "iori-gateway-browser-session"
	IoriVaultRouteBody           Key = "iori-vault-route-body"
	IoriD5LeaseSeed              Key = "iori-d5-lease-seed"
	IoriD5LeasePublic            Key = "iori-d5-lease-public"
	KanameJWKSEncryption         Key = "kaname-jwks-encryption"
	KanameSecondFactorEncryption Key = "kaname-second-factor-encryption"
	KanameMailCodes              Key = "kaname-mail-codes"
	EnvoyOIDCHMAC                Key = "envoy-oidc-hmac"
)

// Path returns the mount-relative logical key path for a catalog entry.
func (k Key) Path() (string, bool) {
	switch k {
	case IoriPreconditions:
		return "prt-iori/preconditions/v1", true
	case IoriCursors:
		return "prt-iori/cursors/v1", true
	case IoriVaultDigests:
		return "prt-iori/vault-digests/v1", true
	case IoriCLISession:
		return "prt-iori/cli-session/v1", true
	case IoriGatewayBrowserSession:
		return "prt-iori/gateway-browser-session/v1", true
	case IoriVaultRouteBody:
		return "prt-iori/vault-route-body/v1", true
	case IoriD5LeaseSeed:
		return "prt-iori/d5-lease-signing-seed/v1", true
	case IoriD5LeasePublic:
		return "prt-iori/d5-lease-signing-public/v1", true
	case KanameJWKSEncryption:
		return "prt-kaname/jwks-encryption/v1", true
	case KanameSecondFactorEncryption:
		return "prt-kaname/second-factor-encryption/v1", true
	case KanameMailCodes:
		return "prt-kaname/mail-codes/v1", true
	case EnvoyOIDCHMAC:
		return "prt-envoy/envoy-oidc/v1", true
	default:
		return "", false
	}
}

func (k Key) usesHex() bool {
	return k == KanameJWKSEncryption || k == KanameSecondFactorEncryption
}

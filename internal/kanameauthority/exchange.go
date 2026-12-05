// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kanameauthority

import (
	"context"
	"regexp"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/PRO-Robotech/iori/internal/access"
)

const maxGrantJWT = 8 << 10

var compactGrant = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)

func (c *Clients) ExchangeVaultGrant(ctx context.Context, token []byte, proofs access.VaultExchangeRequest) (access.VaultExchangeResponse, error) {
	if len(token) == 0 || len(token) > maxRequest || len(proofs.MetadataJWS) == 0 || len(proofs.MetadataJWS) > maxRequest ||
		len(proofs.RoleJWS) == 0 || len(proofs.RoleJWS) > maxRequest || len(token)+len(proofs.MetadataJWS)+len(proofs.RoleJWS) >= maxRequest {
		return access.VaultExchangeResponse{}, access.ErrUnavailable
	}
	method := c.contract.exchange
	request := dynamicpb.NewMessage(method.Input())
	metadataJWS, roleJWS := []byte(proofs.MetadataJWS), []byte(proofs.RoleJWS)
	defer clear(metadataJWS)
	defer clear(roleJWS)
	set(request, "access_token", protoreflect.ValueOfBytes(token))
	set(request, "iori_metadata_jws", protoreflect.ValueOfBytes(metadataJWS))
	set(request, "vault_role_jws", protoreflect.ValueOfBytes(roleJWS))
	reply, code := invokeOwner(ctx, c.exchange, method, request)
	switch code {
	case codes.Unauthenticated:
		return access.VaultExchangeResponse{}, access.ErrUnauthenticated
	case codes.PermissionDenied:
		return access.VaultExchangeResponse{}, access.ErrVaultExchangeDenied
	case codes.OK:
		// The grant verifier checks the signature and binds expiry to its claims.
		jwt := get(reply, "grant_jwt").String()
		expires, ok := readTimestamp(reply, "expires_at")
		if ok && expires.Nanosecond() == 0 && time.Now().Before(expires) && len(jwt) <= maxGrantJWT &&
			compactGrant.MatchString(jwt) && onlyMappedFields(reply, exchangeReply) {
			return access.VaultExchangeResponse{JWT: jwt, ExpiresAt: expires}, nil
		}
	}
	return access.VaultExchangeResponse{}, access.ErrUnavailable
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloaddelivery

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	maxWorkloadGrantBytes    = 8 << 10
	maxWorkloadGrantLifetime = 20 * time.Second
)

var errInvalidWorkloadGrant = errors.New("invalid workload Vault grant")

type grantExpectation struct {
	Scope     Scope
	Reference Reference
	PodUID    string
	AttemptID string
	Audience  string
	Issuer    string
	SubjectID string
	KeyID     string
}

type workloadGrantHeader struct {
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid"`
	Type      string `json:"typ"`
}

type workloadGrantClaims struct {
	SchemaVersion        int                       `json:"sv"`
	Issuer               string                    `json:"iss"`
	SubjectID            string                    `json:"sub"`
	Audience             []string                  `json:"aud"`
	JTI                  string                    `json:"jti"`
	IssuedAt             int64                     `json:"iat"`
	NotBefore            int64                     `json:"nbf"`
	Expiration           int64                     `json:"exp"`
	Scope                Scope                     `json:"scope"`
	PodUID               string                    `json:"pod_uid"`
	AttemptID            string                    `json:"attempt_id"`
	AuthorizationDetails []workloadGrantPathAccess `json:"authorization_details"`
}

type workloadGrantPathAccess struct {
	Type               string                 `json:"type"`
	Path               string                 `json:"path"`
	Capabilities       []string               `json:"capabilities"`
	RequiredParameters []string               `json:"required_parameters"`
	AllowedParameters  workloadReadParameters `json:"allowed_parameters"`
}

type workloadReadParameters struct {
	Version []string `json:"version"`
}

func validWorkloadGrantKey(key *rsa.PublicKey) bool {
	return key != nil && key.N != nil && key.N.Sign() > 0 && key.N.Bit(0) == 1 &&
		key.N.BitLen() >= 2048 && key.N.BitLen() <= 8192 && key.E >= 3 && key.E <= 1<<31-1 && key.E%2 == 1
}

func verifyGrant(raw string, key *rsa.PublicKey, expected grantExpectation, now time.Time) (time.Time, string, error) {
	if len(raw) == 0 || len(raw) > maxWorkloadGrantBytes || strings.ContainsAny(raw, "\r\n") ||
		!validWorkloadGrantKey(key) || !jwsv1.ValidID(expected.KeyID) {
		return time.Time{}, "", errInvalidWorkloadGrant
	}
	parts := strings.SplitN(raw, ".", 4)
	if len(parts) != 3 {
		return time.Time{}, "", errInvalidWorkloadGrant
	}
	encoding := base64.RawURLEncoding.Strict()
	encodedHeader, err := encoding.DecodeString(parts[0])
	var header workloadGrantHeader
	if err != nil || !jwsv1.DecodeCanonical(encodedHeader, &header) ||
		header.Algorithm != "RS256" || header.Type != "at+jwt" || header.KeyID != expected.KeyID {
		return time.Time{}, "", errInvalidWorkloadGrant
	}
	signature, err := encoding.DecodeString(parts[2])
	if err != nil || len(signature) != key.Size() {
		return time.Time{}, "", errInvalidWorkloadGrant
	}
	digest := sha256.Sum256([]byte(raw[:len(parts[0])+1+len(parts[1])]))
	if rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature) != nil {
		return time.Time{}, "", errInvalidWorkloadGrant
	}
	payload, err := encoding.DecodeString(parts[1])
	var claims workloadGrantClaims
	if err != nil || !jwsv1.DecodeCanonical(payload, &claims) || !claims.matches(expected) ||
		claims.IssuedAt <= 0 || claims.IssuedAt != claims.NotBefore || claims.IssuedAt > now.Unix() ||
		claims.Expiration <= claims.IssuedAt || claims.Expiration > jwsv1.MaxSafeEpoch ||
		claims.Expiration-claims.IssuedAt > int64(maxWorkloadGrantLifetime/time.Second) {
		return time.Time{}, "", errInvalidWorkloadGrant
	}
	expires := time.Unix(claims.Expiration, 0).UTC()
	if !now.Before(expires) {
		return time.Time{}, "", errInvalidWorkloadGrant
	}
	return expires, claims.JTI, nil
}

func (claims workloadGrantClaims) matches(expected grantExpectation) bool {
	if claims.SchemaVersion != 1 || claims.Issuer == "" || claims.Issuer != expected.Issuer ||
		claims.SubjectID == "" || claims.SubjectID != expected.SubjectID || expected.Audience == "" ||
		!slices.Equal(claims.Audience, []string{expected.Audience}) || !ids.IsValid(claims.JTI, "tok") ||
		claims.Scope != expected.Scope || claims.PodUID != expected.PodUID || !jwsv1.ValidJTI(claims.PodUID) ||
		claims.AttemptID != expected.AttemptID || !jwsv1.ValidJTI(claims.AttemptID) || len(claims.AuthorizationDetails) != 1 {
		return false
	}
	reference := expected.Reference
	detail := claims.AuthorizationDetails[0]
	return positiveDecimal(reference.Version) &&
		detail.Type == "vault:path_access" && reference.Path != "" && detail.Path == reference.Path &&
		slices.Equal(detail.Capabilities, []string{"read"}) && slices.Equal(detail.RequiredParameters, []string{"version"}) &&
		slices.Equal(detail.AllowedParameters.Version, []string{reference.Version})
}

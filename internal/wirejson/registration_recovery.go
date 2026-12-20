// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package wirejson

import (
	"strings"
	"unicode"

	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/PRO-Robotech/iori/internal/apierror"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// RegistrationRecoveryClaim reads the claim marker after Validate has checked
// the recovery input against its protobuf descriptor.
func RegistrationRecoveryClaim(raw []byte) (bool, error) {
	var input ioriv1.RecoverRegistrationInput
	if (protojson.UnmarshalOptions{RecursionLimit: 32}).Unmarshal(raw, &input) != nil {
		return false, BadBody("", "FORMAT", "invalid registration recovery input")
	}
	return input.GetClaimWorkload(), nil
}

// RegistrationRecoveryCredential separates reservation readback from a claim
// carrying a dedicated registration credential and a journal key.
func RegistrationRecoveryCredential(claim bool, registration, keys []string) (string, error) {
	if !claim {
		if len(registration) != 0 || len(keys) != 0 {
			return "", apierror.Detail(codes.InvalidArgument, "BAD_REQUEST", "unexpected workload claim credentials", "fix_input", false)
		}
		return "", nil
	}
	if len(registration) != 1 {
		return "", apierror.Authentication()
	}
	scheme, bearer, ok := strings.Cut(registration[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || bearer == "" || len(bearer) > 16<<10 ||
		strings.ContainsRune(bearer, ',') || strings.IndexFunc(bearer, registrationBearerSeparator) >= 0 {
		return "", apierror.Authentication()
	}
	if len(keys) != 1 || keys[0] == "" {
		return "", apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/idempotencyKey", "FORMAT", "provide one idempotency key")
	}
	return bearer, nil
}

func registrationBearerSeparator(r rune) bool {
	return unicode.IsSpace(r) || unicode.IsControl(r)
}

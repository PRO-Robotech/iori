// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/wirejson"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const registrationRecoveryRoute = "ApplicationService_RecoverRegistration"

var (
	errRecoveryBodyTooLarge    = errors.New("registration recovery body too large")
	errRecoveryContentEncoding = errors.New("registration recovery body encoding unsupported")
)

func readRegistrationRecoveryClaim(w http.ResponseWriter, r *http.Request) (bool, error) {
	const limit = 256 << 10
	if r.Body == nil || r.URL.RawQuery != "" {
		return false, ErrInvalidRequest
	}
	if len(r.Header.Values("Content-Encoding")) != 0 {
		return false, errRecoveryContentEncoding
	}
	if r.ContentLength > limit {
		return false, errRecoveryBodyTooLarge
	}
	body := http.MaxBytesReader(w, r.Body, limit)
	defer body.Close()
	raw, err := io.ReadAll(body)
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return false, errRecoveryBodyTooLarge
	}
	if err != nil || wirejson.Validate(raw, (&ioriv1.RecoverRegistrationInput{}).ProtoReflect().Descriptor()) != nil {
		return false, ErrInvalidRequest
	}
	claim, err := wirejson.RegistrationRecoveryClaim(raw)
	if err != nil {
		return false, ErrInvalidRequest
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	return claim, nil
}

func registrationRecoveryBearer(claim bool, headers http.Header) (string, error) {
	registrationBearer, err := wirejson.RegistrationRecoveryCredential(claim,
		headers.Values(wirejson.RegistrationAuthorizationHeader), headers.Values(idempotencyHeader))
	if err != nil {
		if status.Code(err) == codes.Unauthenticated {
			return "", ErrUnauthorized
		}
		return "", ErrInvalidRequest
	}
	if claim {
		_, primaryBearer, _ := strings.Cut(headers.Get("Authorization"), " ")
		if registrationBearer == primaryBearer {
			return "", ErrUnauthorized
		}
	}
	return registrationBearer, nil
}

func (p *Policy) authorizeRegistrationClaim(ctx context.Context, r *http.Request, primary access.Actor) error {
	if p.catalog == nil {
		return ErrUnavailable
	}
	bearer, err := registrationRecoveryBearer(true, r.Header)
	if err != nil {
		return err
	}
	registration, err := p.catalog.Authenticate(ctx, bearer)
	if err != nil {
		return authorityFailure(err)
	}
	now := time.Now()
	if registration.SubjectID != primary.SubjectID || registration.ClientID == "" || registration.ClientID == primary.ClientID ||
		registration.DirectAudience == "" || registration.DirectAudience == primary.DirectAudience ||
		registration.Level < 2 || registration.InstallationController ||
		!now.Before(registration.ExpiresAt) || !now.Before(primary.ExpiresAt) {
		return ErrUnauthorized
	}
	if primary.AccountID != "" && registration.AccountID != "" && primary.AccountID != registration.AccountID {
		return ErrNotFound
	}
	return nil
}

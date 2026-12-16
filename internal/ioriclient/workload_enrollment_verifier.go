// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
)

// ErrNativeWorkloadEnrollmentRejected means the expected completed FEDERATED
// issuance and enabled service account could not be confirmed. Transport
// failures and upstream unavailability are reported separately.
var ErrNativeWorkloadEnrollmentRejected = errors.New("Kaname workload enrollment evidence did not verify")

// NativeWorkloadEnrollment describes the public effect expected from the exact
// Kaname operation. SubjectID is the original human principal.
type NativeWorkloadEnrollment struct {
	AccountID        string
	ApplicationID    string
	ServiceAccountID string
	ClientID         string
	OperationID      string
	Audience         string
	SubjectID        string
	ExpiresAt        time.Time
}

// WorkloadEnrollmentVerifier can only read workload enrollment evidence at
// its pinned Kaname origin.
type WorkloadEnrollmentVerifier struct {
	origin    url.URL
	transport *http.Transport
	timeout   time.Duration
}

func NewWorkloadEnrollmentVerifier(origin string, roots *x509.CertPool, timeout time.Duration) (*WorkloadEnrollmentVerifier, error) {
	pinnedOrigin, err := parseOrigin(origin)
	if err != nil || pinnedOrigin.String() != origin || roots == nil || roots.Equal(x509.NewCertPool()) || timeout <= 0 {
		return nil, inputError("native Kaname enrollment verification requires a pinned HTTPS origin, CA and timeout")
	}
	return &WorkloadEnrollmentVerifier{
		origin: pinnedOrigin, transport: newTransport(roots.Clone(), true), timeout: timeout,
	}, nil
}

func (c *WorkloadEnrollmentVerifier) Close() { c.transport.CloseIdleConnections() }

// VerifyWorkloadEnrollment reads the original human-owned Issue operation and
// its live service account. The caller supplies the already verified Kaname
// bearer for the same human. The operation confirms issuance metadata; live
// proof of the external federation binding belongs to the workload boundary.
func (c *WorkloadEnrollmentVerifier) VerifyWorkloadEnrollment(ctx context.Context, expected NativeWorkloadEnrollment, bearer string) error {
	if c == nil || c.transport == nil {
		return protocolError("Kaname workload enrollment verifier is unavailable")
	}
	if !ids.IsValid(expected.AccountID, "acc") || !applicationID.MatchString(expected.ApplicationID) ||
		!ids.IsValid(expected.ServiceAccountID, "sva") || !ids.IsValid(expected.ClientID, "soc") ||
		!ids.IsValid(expected.OperationID, "iop") || !registrationUser(expected.SubjectID) ||
		!validWorkloadFederationAudience(expected.Audience) || !expected.ExpiresAt.After(time.Now()) ||
		len(bearer) > 16<<10 || !compactJWT.MatchString(bearer) {
		return ErrNativeWorkloadEnrollmentRejected
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}

	input := WorkloadFederationInput{
		AccountID: expected.AccountID, ApplicationID: expected.ApplicationID,
		ServiceAccountID: expected.ServiceAccountID, VaultAudience: expected.Audience,
	}
	ticket := WorkloadFederationTicket{
		OperationID: expected.OperationID, ClientID: expected.ClientID, SubjectID: expected.SubjectID,
	}
	raw, err := c.read(ctx, nativeKanameOperationsPath+expected.OperationID, bearer)
	if err != nil {
		return err
	}
	op, _, err := decodeWorkloadFederationOperation(raw, input, ticket)
	clear(raw)
	if err != nil || !op.GetDone() || op.GetError() != nil {
		return ErrNativeWorkloadEnrollmentRejected
	}
	_, expires, err := verifyWorkloadFederationResult(op, input, ticket)
	if err != nil || !expires.Equal(expected.ExpiresAt) {
		return ErrNativeWorkloadEnrollmentRejected
	}

	raw, err = c.read(ctx, nativeKanameServiceAccountsPath+expected.ServiceAccountID, bearer)
	if err != nil {
		return err
	}
	matches := matchesWorkloadServiceAccount(raw, input)
	clear(raw)
	if !matches || !expires.After(time.Now()) {
		return ErrNativeWorkloadEnrollmentRejected
	}
	return ctx.Err()
}

func (c *WorkloadEnrollmentVerifier) read(ctx context.Context, path, bearer string) ([]byte, error) {
	raw, _, err := nativeKanameRequestJSON(ctx, c.origin, c.transport, http.MethodGet, path, nil, bearer, maxWorkloadFederationReply)
	switch ExitCode(err) {
	case 3, 4, 5:
		return nil, ErrNativeWorkloadEnrollmentRejected
	default:
		return raw, err
	}
}

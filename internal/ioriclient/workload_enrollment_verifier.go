// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// ErrNativeWorkloadEnrollmentRejected means the completed account creation,
// FEDERATED issuance, or enabled service account could not be confirmed.
// Transport failures and upstream unavailability are reported separately.
var ErrNativeWorkloadEnrollmentRejected = errors.New("Kaname workload enrollment evidence did not verify")

// NativeWorkloadEnrollment describes the public effects expected from the
// exact Kaname operations. SubjectID is the original human principal.
type NativeWorkloadEnrollment struct {
	AccountID                 string
	ApplicationID             string
	ServiceAccountID          string
	ServiceAccountOperationID string
	ClientID                  string
	OperationID               string
	Audience                  string
	SubjectID                 string
	ExpiresAt                 time.Time
}

// WorkloadEnrollmentVerifier can only read workload enrollment evidence at
// its pinned Kaname origin.
type WorkloadEnrollmentVerifier struct {
	origin    url.URL
	transport *workloadEnrollmentTransport
	timeout   time.Duration
}

// WorkloadEnrollmentTLS combines the installed peer check with the live trust
// deadline for the verified chain. A zero deadline rejects the connection.
type WorkloadEnrollmentTLS struct {
	Config       *tls.Config
	PeerDeadline func(tls.ConnectionState, time.Time) time.Time
}

func (expected NativeWorkloadEnrollment) valid() bool {
	return ids.IsValid(expected.AccountID, "acc") && applicationID.MatchString(expected.ApplicationID) &&
		ids.IsValid(expected.ServiceAccountID, "sva") && ids.IsValid(expected.ClientID, "soc") &&
		ids.IsValid(expected.ServiceAccountOperationID, "iop") && ids.IsValid(expected.OperationID, "iop") &&
		expected.ServiceAccountOperationID != expected.OperationID && registrationUser(expected.SubjectID) &&
		validWorkloadFederationAudience(expected.Audience) && expected.ExpiresAt.After(time.Now())
}

func NewWorkloadEnrollmentVerifier(origin string, roots *x509.CertPool, timeout time.Duration) (*WorkloadEnrollmentVerifier, error) {
	return newWorkloadEnrollmentVerifier(origin, roots, timeout, WorkloadEnrollmentTLS{})
}

// NewWorkloadEnrollmentVerifierWithTLS verifies the installed Kaname server and
// bounds each operation by the lifetimes of the system CA chains it uses.
func NewWorkloadEnrollmentVerifierWithTLS(origin string, profile WorkloadEnrollmentTLS, timeout time.Duration) (*WorkloadEnrollmentVerifier, error) {
	config := profile.Config
	if config == nil || config.InsecureSkipVerify || config.VerifyConnection == nil || profile.PeerDeadline == nil {
		return nil, inputError("native Kaname enrollment requires verified TLS and its installed peer check")
	}
	return newWorkloadEnrollmentVerifier(origin, config.RootCAs, timeout, profile)
}

func newWorkloadEnrollmentVerifier(origin string, roots *x509.CertPool, timeout time.Duration, profile WorkloadEnrollmentTLS) (*WorkloadEnrollmentVerifier, error) {
	pinnedOrigin, err := parseOrigin(origin)
	if err != nil || pinnedOrigin.String() != origin || roots == nil || roots.Equal(x509.NewCertPool()) || timeout <= 0 {
		return nil, inputError("native Kaname enrollment verification requires a pinned HTTPS origin, CA and timeout")
	}
	transport := newTransport(roots.Clone(), true)
	if profile.Config != nil {
		transport.TLSClientConfig.VerifyConnection = profile.Config.VerifyConnection
	}
	return &WorkloadEnrollmentVerifier{
		origin:    pinnedOrigin,
		transport: &workloadEnrollmentTransport{Transport: transport, peerDeadline: profile.PeerDeadline},
		timeout:   timeout,
	}, nil
}

func (c *WorkloadEnrollmentVerifier) Close() { c.transport.CloseIdleConnections() }

// VerifyWorkloadEnrollment reads the original human-owned account creation and
// key issuance operations and the live service account. The caller supplies
// the verified Kaname bearer for the same human. Live proof of the external
// federation binding belongs to the workload boundary.
func (c *WorkloadEnrollmentVerifier) VerifyWorkloadEnrollment(ctx context.Context, expected NativeWorkloadEnrollment, bearer string) error {
	if c == nil || c.transport == nil {
		return protocolError("Kaname workload enrollment verifier is unavailable")
	}
	if !expected.valid() || len(bearer) > 16<<10 || !compactJWT.MatchString(bearer) {
		return ErrNativeWorkloadEnrollmentRejected
	}
	ctx, cancel := c.enrollmentContext(ctx)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}

	input := WorkloadFederationInput{
		AccountID: expected.AccountID, ApplicationID: expected.ApplicationID,
		ServiceAccountID: expected.ServiceAccountID, VaultAudience: expected.Audience,
	}
	raw, err := c.read(ctx, nativeKanameOperationsPath+expected.OperationID, bearer)
	if err != nil {
		return err
	}
	match := matchingWorkloadFederationIssuance(raw, input, expected)
	clear(raw)
	if !match {
		return ErrNativeWorkloadEnrollmentRejected
	}

	ticket := WorkloadServiceAccountTicket{OperationID: expected.ServiceAccountOperationID, ServiceAccountID: expected.ServiceAccountID}
	raw, err = c.read(ctx, nativeKanameOperationsPath+ticket.OperationID, bearer)
	if err != nil {
		return err
	}
	_, complete, err := decodeWorkloadServiceAccount(raw, expected.AccountID, expected.ApplicationID, expected.SubjectID, ticket)
	clear(raw)
	if err != nil || !complete {
		return ErrNativeWorkloadEnrollmentRejected
	}

	raw, err = c.read(ctx, nativeKanameServiceAccountsPath+expected.ServiceAccountID, bearer)
	if err != nil {
		return err
	}
	matches := matchesWorkloadServiceAccount(raw, input)
	clear(raw)
	if !matches || !expected.ExpiresAt.After(time.Now()) {
		return ErrNativeWorkloadEnrollmentRejected
	}
	return workloadEnrollmentResult(ctx)
}

func matchingWorkloadFederationIssuance(raw []byte, input WorkloadFederationInput, expected NativeWorkloadEnrollment) bool {
	ticket := WorkloadFederationTicket{
		OperationID: expected.OperationID, ClientID: expected.ClientID, SubjectID: expected.SubjectID,
	}
	op, _, err := decodeWorkloadFederationOperation(raw, input, ticket)
	if err != nil || !op.GetDone() || op.GetError() != nil {
		return false
	}
	_, expires, err := verifyWorkloadFederationResult(op, input, ticket)
	return err == nil && expires.Equal(expected.ExpiresAt)
}

// VerifyActiveWorkloadIdentity corroborates the original account creation and
// issuance alongside live account and key metadata using the human Kaname
// registration credential.
func (c *ChildRegistrationClient) VerifyActiveWorkloadIdentity(ctx context.Context, expected NativeWorkloadEnrollment, accountOperationID string) error {
	user, human := strings.CutPrefix(expected.SubjectID, "user:")
	if !expected.valid() || !human || !ids.IsValid(user, "usr") || accountOperationID != expected.ServiceAccountOperationID {
		return ErrNativeWorkloadEnrollmentRejected
	}
	ctx, cancel := context.WithTimeout(ctx, 2*defaultRequestTimeout)
	defer cancel()

	ticket := WorkloadServiceAccountTicket{OperationID: accountOperationID, ServiceAccountID: expected.ServiceAccountID}
	done, _, err := c.PollWorkloadServiceAccount(ctx, expected.AccountID, expected.ApplicationID, expected.SubjectID, ticket)
	if err != nil {
		return err
	}
	if !done {
		return ErrNativeWorkloadEnrollmentRejected
	}
	credential, err := c.nativeKanameCredential(ctx, expected.SubjectID)
	if err != nil {
		return err
	}
	input := WorkloadFederationInput{AccountID: expected.AccountID, ApplicationID: expected.ApplicationID,
		ServiceAccountID: expected.ServiceAccountID, VaultAudience: expected.Audience}
	raw, _, err := c.nativeKanameJSON(ctx, http.MethodGet, nativeKanameOperationsPath+expected.OperationID, nil,
		credential, maxWorkloadFederationReply)
	if err != nil {
		return err
	}
	match := matchingWorkloadFederationIssuance(raw, input, expected)
	clear(raw)
	if !match {
		return ErrNativeWorkloadEnrollmentRejected
	}
	accountPath := nativeKanameServiceAccountsPath + expected.ServiceAccountID
	raw, _, err = c.nativeKanameJSON(ctx, http.MethodGet, accountPath, nil, credential, maxWorkloadFederationReply)
	if err != nil {
		return err
	}
	match = matchesWorkloadServiceAccount(raw, input)
	clear(raw)
	if !match {
		return ErrNativeWorkloadEnrollmentRejected
	}
	return c.verifyLiveWorkloadKey(ctx, accountPath+"/keys", user, expected)
}

func (c *ChildRegistrationClient) verifyLiveWorkloadKey(ctx context.Context, path, user string, expected NativeWorkloadEnrollment) error {
	query := url.Values{"pageSize": {"20"}}
	seenTokens := make(map[string]bool)
	for {
		var page iamv1.ListSAKeysResponse
		if err := c.projectRequest(ctx, http.MethodGet, path, query, nil, expected.SubjectID, projectReadLimit, &page); err != nil {
			return err
		}
		if len(page.GetKeys()) > 20 {
			return ErrNativeWorkloadEnrollmentRejected
		}
		var selected *iamv1.ServiceAccountOAuthClient
		for _, key := range page.GetKeys() {
			if !ids.IsValid(key.GetId(), "soc") || key.GetSvaId() != expected.ServiceAccountID {
				return ErrNativeWorkloadEnrollmentRejected
			}
			if key.GetId() == expected.ClientID {
				if selected != nil {
					return ErrNativeWorkloadEnrollmentRejected
				}
				selected = key
			}
		}
		if selected != nil {
			expires := selected.GetExpiresAt()
			created := selected.GetCreatedAt()
			now := time.Now()
			if selected.GetName() != expected.ApplicationID || selected.GetCreatedByUserId() != user ||
				selected.GetCredentialKind() != iamv1.CredentialKind_CREDENTIAL_KIND_FEDERATED ||
				expires.CheckValid() != nil || created.CheckValid() != nil || !expires.AsTime().After(now) ||
				created.AsTime().After(now.Add(workloadFederationClockSkew)) || !expires.AsTime().After(created.AsTime()) ||
				!expires.AsTime().Equal(expected.ExpiresAt) {
				return ErrNativeWorkloadEnrollmentRejected
			}
			return ctx.Err()
		}
		token := page.GetNextPageToken()
		if token == "" || len(token) > 4096 || seenTokens[token] {
			return ErrNativeWorkloadEnrollmentRejected
		}
		seenTokens[token] = true
		query.Set("pageToken", token)
	}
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

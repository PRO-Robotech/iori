// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

const (
	nativeKanameServiceAccountsPath = "/iam/v1/serviceAccounts/"
	nativeKanameOperationsPath      = "/operations/"
	maxWorkloadFederationReply      = 16 << 10
	workloadFederationClockSkew     = 30 * time.Second
	workloadFederationMetadataType  = "type.googleapis.com/kaname.cloud.iam.v1.IssueSAKeyMetadata"
	workloadFederationResponseType  = "type.googleapis.com/kaname.cloud.iam.v1.IssueSAKeyResponse"

	// Matches SerializationConflictTerminalText in Kaname's internal/errors.
	workloadFederationAbortText = "conflicting concurrent change, the operation was not applied; submit a new request"
)

// WorkloadFederationInput specifies one Kubernetes subject under a pinned
// issuer key and one Vault audience in the user's Kaname service account.
type WorkloadFederationInput struct {
	AccountID          string
	ApplicationID      string
	ServiceAccountID   string
	Issuer             string
	IssuerPublicKeyPEM string
	VaultAudience      string
	TTLSeconds         int64

	// ServiceAccountOperationID is optional evidence for retrying an
	// unreadable account just created for this workload.
	ServiceAccountOperationID string `json:"-"`
	// The reservation is bound to the issuance request, not to the static
	// cluster trust profile computed before the application exists.
	ReservationOperationID string `json:"-"`
}

// WorkloadFederationTicket contains the accepted operation and client IDs
// needed to resume polling with the same authenticated user and intent.
type WorkloadFederationTicket struct {
	Origin       string
	SubjectID    string
	OperationID  string
	ClientID     string
	IntentDigest string
}

// WorkloadFederationAbort reports Kaname's terminal serialization conflict.
// Confirms binds a GET-confirmed rollback to its original ticket.
type WorkloadFederationAbort struct {
	cause           error
	confirmedTicket *WorkloadFederationTicket
}

func (a *WorkloadFederationAbort) Error() string {
	if a == nil || a.cause == nil {
		return "Kaname workload federation operation failed"
	}
	return a.cause.Error()
}

func (a *WorkloadFederationAbort) Unwrap() error {
	if a == nil {
		return nil
	}
	return a.cause
}

// Confirms reports whether PollWorkloadFederation verified the rollback for
// this exact ticket. An abort returned by SubmitWorkloadFederation needs a poll.
func (a *WorkloadFederationAbort) Confirms(ticket WorkloadFederationTicket) bool {
	return a != nil && a.confirmedTicket != nil && *a.confirmedTicket == ticket
}

// WorkloadFederationReceipt identifies the completed issuance and its absolute
// expiry. Issuer trust is bound by the original intent digest.
type WorkloadFederationReceipt struct {
	OperationID      string
	AccountID        string
	ApplicationID    string
	ServiceAccountID string
	ClientID         string
	VaultAudience    string
	IntentDigest     string
	ExpiresAt        time.Time
}

// ValidateWorkloadFederationTrust validates installation trust before any
// account or key operation needs to be sent to Kaname.
func ValidateWorkloadFederationTrust(issuer, issuerPublicKeyPEM, vaultAudience string, ttlSeconds int64) error {
	_, err := workloadFederationTrust(issuer, issuerPublicKeyPEM, vaultAudience, ttlSeconds)
	return err
}

// PrepareWorkloadFederation returns the stable digest of the exact issuance
// intent so the caller can persist it before submitting the request.
func PrepareWorkloadFederation(input WorkloadFederationInput) (canonicalDigest string, err error) {
	_, digest, err := prepareWorkloadFederation(input)
	return digest, err
}

func prepareWorkloadFederation(input WorkloadFederationInput) (*iamv1.IssueSAKeyRequest, string, error) {
	if !ids.IsValid(input.AccountID, "acc") || !applicationID.MatchString(input.ApplicationID) ||
		!ids.IsValid(input.ServiceAccountID, "sva") {
		return nil, "", inputError("invalid Kaname workload federation identity")
	}
	trust, err := workloadFederationTrust(input.Issuer, input.IssuerPublicKeyPEM, input.VaultAudience, input.TTLSeconds)
	if err != nil {
		return nil, "", err
	}
	// The ID syntax above excludes regular expression metacharacters.
	trust.SubjectPattern = "^system:serviceaccount:" + input.AccountID + ":" + input.ApplicationID + "$"
	request := &iamv1.IssueSAKeyRequest{
		ServiceAccountId: input.ServiceAccountID,
		Name:             input.ApplicationID,
		CredentialKind:   iamv1.CredentialKind_CREDENTIAL_KIND_FEDERATED,
		Audience:         []string{input.VaultAudience},
		TtlSeconds:       input.TTLSeconds,
		TrustedSubjects:  []*iamv1.TrustedSubject{trust},
	}
	if input.ReservationOperationID != "" {
		if !ids.IsValid(input.ReservationOperationID, "ior") {
			return nil, "", inputError("invalid Iori reservation for workload federation")
		}
		request.Labels = map[string]string{WorkloadReservationLabel: input.ReservationOperationID}
	}
	serialized, err := proto.MarshalOptions{Deterministic: true}.Marshal(request)
	if err != nil {
		return nil, "", inputError("cannot encode Kaname workload federation intent")
	}
	digest := sha256.Sum256(append([]byte("iori/kaname-workload-federation/v1\x00"), serialized...))
	return request, "sha256:" + hex.EncodeToString(digest[:]), nil
}

func workloadFederationTrust(issuer, issuerPublicKeyPEM, vaultAudience string, ttlSeconds int64) (*iamv1.TrustedSubject, error) {
	if !validWorkloadFederationIssuer(issuer) || !validWorkloadFederationAudience(vaultAudience) ||
		ttlSeconds <= 0 || ttlSeconds > math.MaxInt64/int64(time.Second) {
		return nil, inputError("invalid Kaname workload federation issuer, audience or expiry")
	}
	publicKey, algorithm, err := workloadFederationIssuerKey(issuerPublicKeyPEM)
	if err != nil {
		return nil, err
	}
	return &iamv1.TrustedSubject{Issuer: issuer, PublicKeyPem: publicKey, KeyAlgorithm: algorithm}, nil
}

func validWorkloadFederationAudience(audience string) bool {
	return audience != "" && len(audience) <= 512 && utf8.ValidString(audience) &&
		strings.IndexFunc(audience, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) < 0
}

func validWorkloadFederationIssuer(raw string) bool {
	if len(raw) > 512 || strings.ContainsAny(raw, "?#\\") ||
		strings.IndexFunc(raw, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return false
	}
	issuer, err := url.Parse(raw)
	if err != nil || issuer.Scheme != "https" || issuer.Opaque != "" || issuer.User != nil ||
		strings.EqualFold(issuer.Hostname(), "localhost") {
		return false
	}
	if _, err := parseOrigin(issuer.Scheme + "://" + issuer.Host); err != nil {
		return false
	}
	if address, err := netip.ParseAddr(issuer.Hostname()); err == nil {
		address = address.Unmap()
		return address.IsGlobalUnicast() && !address.IsPrivate()
	}
	return true
}

func workloadFederationIssuerKey(value string) (string, string, error) {
	invalid := inputError("workload federation requires one supported issuer SPKI public key")
	if len(value) > 8192 {
		return "", "", invalid
	}
	trimmed := []byte(strings.TrimSpace(value))
	block, rest := pem.Decode(trimmed)
	if !bytes.HasPrefix(trimmed, []byte("-----BEGIN PUBLIC KEY-----")) ||
		block == nil || block.Type != "PUBLIC KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return "", "", invalid
	}
	publicKey, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return "", "", invalid
	}
	var algorithm string
	switch key := publicKey.(type) {
	case *rsa.PublicKey:
		if key.N.BitLen() >= 2048 {
			algorithm = "RS256"
		}
	case *ecdsa.PublicKey:
		if key.Curve == elliptic.P256() {
			algorithm = "ES256"
		}
	case ed25519.PublicKey:
		algorithm = "EdDSA"
	}
	if algorithm == "" {
		return "", "", invalid
	}
	return string(pem.EncodeToMemory(block)), algorithm, nil
}

// SubmitWorkloadFederation checks the live service account before sending one
// issuance request. The caller can durably mark that request in beforeSubmit.
func (c *ChildRegistrationClient) SubmitWorkloadFederation(ctx context.Context, input WorkloadFederationInput, expectedSubjectID string, beforeSubmit func() error) (WorkloadFederationTicket, ResponseMeta, error) {
	request, digest, err := prepareWorkloadFederation(input)
	if err != nil {
		return WorkloadFederationTicket{}, ResponseMeta{}, err
	}
	if input.ServiceAccountOperationID != "" && !ids.IsValid(input.ServiceAccountOperationID, "iop") {
		return WorkloadFederationTicket{}, ResponseMeta{}, inputError("invalid Kaname workload service account operation")
	}
	body, err := protojson.Marshal(request)
	if err != nil {
		return WorkloadFederationTicket{}, ResponseMeta{}, inputError("cannot encode Kaname workload federation request")
	}

	ctx, cancel := context.WithTimeout(ctx, defaultRequestTimeout)
	defer cancel()
	credential, meta, err := c.readWorkloadServiceAccountForFederation(ctx, input, expectedSubjectID)
	if err != nil {
		return WorkloadFederationTicket{}, meta, err
	}
	if err := ctx.Err(); err != nil {
		return WorkloadFederationTicket{}, meta, err
	}
	if beforeSubmit != nil {
		if err := beforeSubmit(); err != nil {
			return WorkloadFederationTicket{}, meta, err
		}
	}
	path := nativeKanameServiceAccountsPath + input.ServiceAccountID + "/keys"
	raw, meta, err := c.nativeKanameJSON(ctx, http.MethodPost, path, body, credential, maxWorkloadFederationReply)
	if err != nil {
		return WorkloadFederationTicket{}, meta, err
	}
	defer clear(raw)
	ticket := WorkloadFederationTicket{Origin: c.origin.String(), SubjectID: expectedSubjectID, IntentDigest: digest}
	op, clientID, err := decodeWorkloadFederationOperation(raw, input, ticket)
	if err != nil {
		return WorkloadFederationTicket{}, meta, ambiguousMutation()
	}
	ticket.OperationID, ticket.ClientID = op.GetId(), clientID
	if failure := op.GetError(); failure != nil {
		return ticket, meta, workloadFederationOperationError(failure, nil)
	}
	if op.GetResponse() != nil {
		if _, err := workloadFederationReceipt(op, input, ticket); err != nil {
			return ticket, meta, err
		}
	}
	return ticket, meta, nil
}

// readWorkloadServiceAccountForFederation retries a read only when the original
// completed Create operation proves the same user created this exact SA for
// this application. The eventual successful read still requires live access.
func (c *ChildRegistrationClient) readWorkloadServiceAccountForFederation(ctx context.Context, input WorkloadFederationInput,
	expectedSubjectID string,
) (Credential, ResponseMeta, error) {
	path := nativeKanameServiceAccountsPath + input.ServiceAccountID
	delays := [...]time.Duration{250 * time.Millisecond, 500 * time.Millisecond, time.Second, 2 * time.Second}
	var clientID string
	for attempt := 0; ; attempt++ {
		credential, err := c.nativeKanameCredential(ctx, expectedSubjectID)
		if err != nil {
			return Credential{}, ResponseMeta{}, err
		}
		if clientID != "" && credential.ClientID != clientID {
			return Credential{}, ResponseMeta{}, &requestError{message: "Kaname registration client changed", code: 3}
		}
		clientID = credential.ClientID
		raw, meta, err := c.nativeKanameJSON(ctx, http.MethodGet, path, nil, credential, maxWorkloadFederationReply)
		if err == nil {
			matches := matchesWorkloadServiceAccount(raw, input)
			clear(raw)
			if !matches {
				return Credential{}, meta, protocolError("Kaname workload service account did not verify")
			}
			return credential, meta, nil
		}
		if input.ServiceAccountOperationID == "" || attempt == len(delays) ||
			(meta.HTTPStatus != http.StatusNotFound && meta.HTTPStatus != http.StatusServiceUnavailable) {
			return Credential{}, meta, err
		}
		wait := max(delays[attempt], meta.RetryAfter)
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= wait {
			return Credential{}, meta, err
		}
		if attempt == 0 {
			ticket := WorkloadServiceAccountTicket{OperationID: input.ServiceAccountOperationID, ServiceAccountID: input.ServiceAccountID}
			confirmed, _, _ := c.pollWorkloadServiceAccount(ctx, input.AccountID, input.ApplicationID, expectedSubjectID, ticket, credential)
			if !confirmed {
				return Credential{}, meta, err
			}
		}
		select {
		case <-ctx.Done():
			return Credential{}, meta, transportError(ctx.Err(), false)
		case <-time.After(wait):
		}
	}
}

func matchesWorkloadServiceAccount(raw []byte, input WorkloadFederationInput) bool {
	var account iamv1.ServiceAccount
	return wireJSON.Unmarshal(raw, &account) == nil && account.GetId() == input.ServiceAccountID &&
		account.GetAccountId() == input.AccountID && account.GetName() == "iori-"+input.ApplicationID && account.GetEnabled() &&
		(input.ReservationOperationID == "" || account.GetLabels()[WorkloadReservationLabel] == input.ReservationOperationID)
}

// PollWorkloadFederation reads only the accepted operation. A nil receipt and
// nil error means Kaname has yet to complete it.
func (c *ChildRegistrationClient) PollWorkloadFederation(ctx context.Context, input WorkloadFederationInput, ticket WorkloadFederationTicket, expectedSubjectID string) (*WorkloadFederationReceipt, ResponseMeta, error) {
	digest, err := PrepareWorkloadFederation(input)
	if err != nil {
		return nil, ResponseMeta{}, err
	}
	if ticket.Origin != c.origin.String() || ticket.SubjectID != expectedSubjectID || ticket.IntentDigest != digest ||
		!ids.IsValid(ticket.OperationID, "iop") || !ids.IsValid(ticket.ClientID, "soc") {
		return nil, ResponseMeta{}, inputError("invalid Kaname workload federation ticket")
	}

	ctx, cancel := context.WithTimeout(ctx, defaultRequestTimeout)
	defer cancel()
	credential, err := c.nativeKanameCredential(ctx, expectedSubjectID)
	if err != nil {
		return nil, ResponseMeta{}, err
	}
	raw, meta, err := c.nativeKanameJSON(ctx, http.MethodGet, nativeKanameOperationsPath+ticket.OperationID, nil, credential, maxWorkloadFederationReply)
	if err != nil {
		return nil, meta, err
	}
	defer clear(raw)
	op, _, err := decodeWorkloadFederationOperation(raw, input, ticket)
	if err != nil || !op.GetDone() {
		return nil, meta, err
	}
	if failure := op.GetError(); failure != nil {
		return nil, meta, workloadFederationOperationError(failure, &ticket)
	}
	receipt, err := workloadFederationReceipt(op, input, ticket)
	return receipt, meta, err
}

func workloadFederationOperationError(failure *statuspb.Status, confirmedTicket *WorkloadFederationTicket) error {
	code := failure.GetCode()
	safe := &requestError{message: fmt.Sprintf("Kaname workload federation operation failed (gRPC code %d)", code), code: 10}
	// Kaname preserves optional details. Only the terminal code and exact
	// message identify the rollback, and neither is copied into the journal.
	if code == int32(codes.Aborted) && failure.GetMessage() == workloadFederationAbortText {
		return &WorkloadFederationAbort{cause: safe, confirmedTicket: confirmedTicket}
	}
	return safe
}

func decodeWorkloadFederationOperation(raw []byte, input WorkloadFederationInput, ticket WorkloadFederationTicket) (*operation.Operation, string, error) {
	invalid := protocolError("Kaname workload federation operation did not verify")
	op := new(operation.Operation)
	if wireJSON.Unmarshal(raw, op) != nil || !ids.IsValid(op.GetId(), "iop") ||
		(ticket.OperationID != "" && ticket.OperationID != op.GetId()) ||
		op.GetPrincipalType() != "user" || "user:"+op.GetPrincipalId() != ticket.SubjectID ||
		op.GetCreatedBy() != op.GetPrincipalId() || op.GetDone() != (op.GetResult() != nil) ||
		op.GetMetadata().GetTypeUrl() != workloadFederationMetadataType {
		clear(op.GetResponse().GetValue())
		return nil, "", invalid
	}
	var metadata iamv1.IssueSAKeyMetadata
	if op.GetMetadata().UnmarshalTo(&metadata) != nil || metadata.GetAccountId() != input.AccountID ||
		metadata.GetServiceAccountId() != input.ServiceAccountID || !ids.IsValid(metadata.GetKeyId(), "soc") ||
		(ticket.ClientID != "" && ticket.ClientID != metadata.GetKeyId()) {
		clear(op.GetResponse().GetValue())
		return nil, "", invalid
	}
	return op, metadata.GetKeyId(), nil
}

func workloadFederationReceipt(op *operation.Operation, input WorkloadFederationInput, ticket WorkloadFederationTicket) (*WorkloadFederationReceipt, error) {
	created, expires, err := verifyWorkloadFederationResult(op, input, ticket)
	if err != nil {
		return nil, err
	}
	if expires.After(created.Add(time.Duration(input.TTLSeconds) * time.Second).Add(workloadFederationClockSkew)) {
		return nil, protocolError("Kaname workload federation receipt did not verify")
	}
	return &WorkloadFederationReceipt{
		OperationID: ticket.OperationID, AccountID: input.AccountID, ApplicationID: input.ApplicationID,
		ServiceAccountID: input.ServiceAccountID, ClientID: ticket.ClientID, VaultAudience: input.VaultAudience,
		IntentDigest: ticket.IntentDigest, ExpiresAt: expires,
	}, nil
}

func verifyWorkloadFederationResult(op *operation.Operation, input WorkloadFederationInput, ticket WorkloadFederationTicket) (time.Time, time.Time, error) {
	invalid := protocolError("Kaname workload federation receipt did not verify")
	var response iamv1.IssueSAKeyResponse
	result := op.GetResponse()
	defer clear(result.GetValue())
	if result.GetTypeUrl() != workloadFederationResponseType || result.UnmarshalTo(&response) != nil {
		return time.Time{}, time.Time{}, invalid
	}
	key := response.GetKey()
	created, expires := key.GetCreatedAt(), key.GetExpiresAt()
	// Field 3 is the deprecated client_secret wire field.
	legacySecret := response.ProtoReflect().Descriptor().Fields().ByNumber(3)
	now := time.Now()
	if key.GetId() != ticket.ClientID || response.GetClientId() != ticket.ClientID || response.GetKeyId() != ticket.ClientID ||
		key.GetSvaId() != input.ServiceAccountID || key.GetName() != input.ApplicationID ||
		(input.ReservationOperationID != "" && key.GetLabels()[WorkloadReservationLabel] != input.ReservationOperationID) ||
		"user:"+key.GetCreatedByUserId() != ticket.SubjectID ||
		key.GetCredentialKind() != iamv1.CredentialKind_CREDENTIAL_KIND_FEDERATED ||
		len(response.GetAudiences()) != 1 || response.GetAudiences()[0] != input.VaultAudience ||
		response.GetAlgorithm() != "" || response.GetPrivateKeyPem() != "" || response.GetPublicKeyPem() != "" ||
		response.GetSecret() != "" || (legacySecret != nil && response.ProtoReflect().Has(legacySecret)) ||
		created.CheckValid() != nil || expires.CheckValid() != nil || created.AsTime().After(now.Add(workloadFederationClockSkew)) ||
		!expires.AsTime().After(now) || !expires.AsTime().After(created.AsTime()) {
		return time.Time{}, time.Time{}, invalid
	}
	return created.AsTime(), expires.AsTime().UTC(), nil
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	membershipCreatePath     = "/iam/v1/memberships"
	membershipCreateMetadata = "type.googleapis.com/kaname.cloud.iam.v1.CreateMembershipMetadata"
	membershipCreateResponse = "type.googleapis.com/kaname.cloud.iam.v1.Membership"
)

var (
	// ErrKanameMembershipInviteRejected marks a definitive invite rejection.
	ErrKanameMembershipInviteRejected = errors.New("Kaname membership invitation was rejected")
	// ErrKanameMembershipInviteUncertain means the POST outcome requires reconciliation.
	ErrKanameMembershipInviteUncertain = errors.New("Kaname membership invitation outcome is unknown")
	errKanameMembershipNotFound        = errors.New("Kaname account membership was not found")

	membershipID = regexp.MustCompile(`^` + ids.PrefixMembershipHyphen + `-[0-9a-hjkmnp-tv-z]{17}$`)
	// The Kaname invite API validates a bare email with this syntax and a 254-byte limit.
	membershipEmail = regexp.MustCompile(`^[^\s@]+@[^\s@]+\.[^\s@]+$`)
)

type KanameMembershipStatus string

const (
	KanameMembershipPending   KanameMembershipStatus = "pending"
	KanameMembershipSucceeded KanameMembershipStatus = "succeeded"
	KanameMembershipFailed    KanameMembershipStatus = "failed"
)

// KanameMembership is the caller-visible status of one account membership.
// In an invitation ticket, State is the snapshot taken when the operation finished.
type KanameMembership struct {
	MembershipID string `json:"membershipId"`
	AccountID    string `json:"accountId"`
	UserID       string `json:"userId"`
	State        string `json:"state"`
}

// KanameMembershipTicket identifies the invitation and carries its verified result.
type KanameMembershipTicket struct {
	OperationID string                 `json:"operationId"`
	AccountID   string                 `json:"accountId"`
	Status      KanameMembershipStatus `json:"status"`
	Result      *KanameMembership      `json:"result,omitempty"`
}

// GetKanameMembership reads the current membership of one user in one account.
func (c *ChildRegistrationClient) GetKanameMembership(ctx context.Context, subject, accountID, userID string) (KanameMembership, error) {
	if !validProjectCreateSubject(subject) || !ids.IsValid(accountID, "acc") || !ids.IsValid(userID, "usr") {
		return KanameMembership{}, inputError("expected a canonical Kaname account and user")
	}
	query := url.Values{"filter": {`userId="` + userID + `"`}, "pageSize": {"2"}}
	var list iamv1.ListMembershipsResponse
	if err := c.projectRequest(ctx, http.MethodGet, "/iam/v1/accounts/"+accountID+"/memberships", query, nil,
		subject, projectReadLimit, &list); err != nil {
		return KanameMembership{}, err
	}
	invalid := protocolError("Kaname did not return the requested account membership")
	if list.GetNextPageToken() != "" || len(list.GetMemberships()) > 1 {
		return KanameMembership{}, invalid
	}
	if len(list.GetMemberships()) == 0 {
		return KanameMembership{}, &requestError{message: errKanameMembershipNotFound.Error(), code: 5, cause: errKanameMembershipNotFound}
	}
	member := list.GetMemberships()[0]
	if member.GetAccountId() != accountID || member.GetUserId() != userID || !validKanameMembership(member) {
		return KanameMembership{}, invalid
	}
	return kanameMembershipDetails(member), nil
}

func validKanameMembership(member *iamv1.Membership) bool {
	return membershipID.MatchString(member.GetId()) && (member.GetState() == iamv1.Membership_PENDING || member.GetState() == iamv1.Membership_ACTIVE)
}

func kanameMembershipDetails(member *iamv1.Membership) KanameMembership {
	return KanameMembership{
		MembershipID: member.GetId(), AccountID: member.GetAccountId(), UserID: member.GetUserId(), State: member.GetState().String(),
	}
}

// ValidKanameMembershipInvite checks the account and bare email used for an invitation.
func ValidKanameMembershipInvite(accountID, email string) bool {
	if !ids.IsValid(accountID, "acc") || len(email) > 254 || !utf8.ValidString(email) || !membershipEmail.MatchString(email) {
		return false
	}
	if strings.IndexFunc(email, func(r rune) bool {
		return !unicode.IsGraphic(r) || unicode.IsSpace(r) || unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
	}) >= 0 {
		return false
	}
	address, err := mail.ParseAddress(email)
	return err == nil && address.Name == "" && address.Address == email
}

// StartKanameMembershipInvite submits one membership creation request as the verified user.
func (c *ChildRegistrationClient) StartKanameMembershipInvite(ctx context.Context, subject, accountID, email string) (KanameMembershipTicket, error) {
	if !validProjectCreateSubject(subject) || !ValidKanameMembershipInvite(accountID, email) {
		return KanameMembershipTicket{}, fmt.Errorf("%w: %w", ErrKanameMembershipInviteRejected, inputError("invalid Kaname invitation account, email, or user"))
	}
	body, err := protojson.Marshal(&iamv1.CreateMembershipRequest{AccountId: accountID, Email: email})
	if err != nil {
		return KanameMembershipTicket{}, fmt.Errorf("%w: %w", ErrKanameMembershipInviteRejected, inputError("could not encode Kaname membership invitation"))
	}
	var op operation.Operation
	if err := c.projectRequest(ctx, http.MethodPost, membershipCreatePath, nil, body, subject, projectOperationLimit, &op); err != nil {
		if errors.Is(err, ErrAmbiguous) {
			return KanameMembershipTicket{}, uncertainKanameMembershipInvite(err)
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return KanameMembershipTicket{}, err
		}
		return KanameMembershipTicket{}, fmt.Errorf("%w: %w", ErrKanameMembershipInviteRejected, err)
	}
	// The pinned Kaname POST echoes the submitted email in its description. Use
	// that field only to bind this first reply to the request.
	if op.GetDescription() != "Create membership of "+email+" in account "+accountID {
		return KanameMembershipTicket{}, uncertainKanameMembershipInvite(ambiguousMutation())
	}
	ticket, err := verifyKanameMembershipInvite(&op, subject, KanameMembershipTicket{AccountID: accountID})
	if err != nil && ticket.Status != KanameMembershipFailed {
		return ticket, uncertainKanameMembershipInvite(ambiguousMutation())
	}
	return ticket, err
}

// GetKanameMembershipInvite reads a saved Kaname invitation operation as its original user.
func (c *ChildRegistrationClient) GetKanameMembershipInvite(ctx context.Context, subject, operationID string) (KanameMembershipTicket, error) {
	if !validProjectCreateSubject(subject) || !ids.IsValid(operationID, "iop") {
		return KanameMembershipTicket{}, inputError("invalid Kaname membership operation ID or user")
	}
	ticket, err := c.readKanameMembershipInvite(ctx, subject, KanameMembershipTicket{OperationID: operationID})
	if err != nil && ticket.Status != KanameMembershipFailed {
		return KanameMembershipTicket{}, err
	}
	return ticket, err
}

// PollKanameMembershipInvite reads the operation and checks it against the saved account.
func (c *ChildRegistrationClient) PollKanameMembershipInvite(ctx context.Context, subject string, expected KanameMembershipTicket) (KanameMembershipTicket, error) {
	if !validProjectCreateSubject(subject) || !ids.IsValid(expected.OperationID, "iop") || !ids.IsValid(expected.AccountID, "acc") ||
		expected.Result != nil || (expected.Status != "" && expected.Status != KanameMembershipPending) {
		return KanameMembershipTicket{}, inputError("invalid Kaname membership operation ticket or user")
	}
	ticket, err := c.readKanameMembershipInvite(ctx, subject, expected)
	if err != nil && ticket.Status != KanameMembershipFailed {
		return expected, err
	}
	return ticket, err
}

func (c *ChildRegistrationClient) readKanameMembershipInvite(ctx context.Context, subject string, expected KanameMembershipTicket) (KanameMembershipTicket, error) {
	var op operation.Operation
	if err := c.projectRequest(ctx, http.MethodGet, nativeKanameOperationsPath+expected.OperationID, nil, nil, subject, projectOperationLimit, &op); err != nil {
		return KanameMembershipTicket{}, err
	}
	return verifyKanameMembershipInvite(&op, subject, expected)
}

func verifyKanameMembershipInvite(op *operation.Operation, subject string, expected KanameMembershipTicket) (KanameMembershipTicket, error) {
	invalid := protocolError("Kaname membership operation did not match the request")
	var metadata iamv1.CreateMembershipMetadata
	if !projectGrantOperationActor(op, subject) || (expected.OperationID != "" && op.GetId() != expected.OperationID) ||
		op.GetMetadata().GetTypeUrl() != membershipCreateMetadata || op.GetMetadata().UnmarshalTo(&metadata) != nil ||
		!ids.IsValid(metadata.GetAccountId(), "acc") || !ids.IsValid(metadata.GetUserId(), "usr") ||
		(expected.AccountID != "" && metadata.GetAccountId() != expected.AccountID) {
		return KanameMembershipTicket{}, invalid
	}
	ticket := KanameMembershipTicket{OperationID: op.GetId(), AccountID: metadata.GetAccountId(), Status: KanameMembershipPending}
	if !op.GetDone() {
		return ticket, nil
	}
	if failure := op.GetError(); failure != nil {
		code := codes.Code(failure.GetCode())
		if code < codes.Canceled || code > codes.Unauthenticated {
			return ticket, invalid
		}
		ticket.Status = KanameMembershipFailed
		return ticket, kanameOperationFailure(code, "membership invitation", ErrKanameMembershipInviteRejected, nil)
	}
	var membership iamv1.Membership
	if op.GetResponse().GetTypeUrl() != membershipCreateResponse || op.GetResponse().UnmarshalTo(&membership) != nil ||
		membership.GetAccountId() != ticket.AccountID || !ids.IsValid(membership.GetUserId(), "usr") || !validKanameMembership(&membership) {
		return ticket, invalid
	}
	// The transaction can find a user created concurrently with admission.
	// The completed Membership carries the confirmed user ID in either case.
	ticket.Status = KanameMembershipSucceeded
	details := kanameMembershipDetails(&membership)
	ticket.Result = &details
	return ticket, nil
}

func uncertainKanameMembershipInvite(err error) error {
	return &requestError{
		message: ErrKanameMembershipInviteUncertain.Error(), code: ExitCode(err),
		ambiguous: true, cause: ErrKanameMembershipInviteUncertain,
	}
}

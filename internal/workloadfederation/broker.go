// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

var (
	ErrApprovalDenied      = errors.New("workload delivery approval does not match")
	ErrApprovalUnavailable = errors.New("workload delivery approval unavailable")
)

// ApprovalQuery identifies a Pod and its sealed delivery plan. It carries no
// tenant, Vault paths or permissions asserted by the requesting Pod.
type ApprovalQuery struct {
	PodName, PodUID                  string
	ProfileID                        string
	LaunchPlanDigest, MaterialDigest string
}

// Approval records the independently observed Pod birth, immutable plan, and
// applied ACL. All fields originate in the installed owner's trusted readers.
type Approval struct {
	Query                      ApprovalQuery
	Scope                      workloaddelivery.Scope
	AuditID, PodOwnerUID       string
	RootControllerUID          string
	FenceTargetID              string
	ACLDigest                  string
	Projection                 vaultgrant.AppliedProjection
	ProfileTokenAudience       string
	VaultAudience              string
	ServiceAccountID, ClientID string
}

// ObserveApproval checks the current fence and applied ACL, then verifies the
// live Pod and owner chain against the sealed plan and the authenticated Pod
// CREATE event. It works before the application starts. A missing or mismatched
// approval returns nil. A dependency failure returns an error.
type ObserveApproval func(context.Context, ApprovalQuery) (*Approval, error)

type reviewer interface {
	Review(context.Context, []byte, string, PodBinding) (ReviewedToken, error)
}

type exchanger interface {
	Issuer() string
	Audience() string
	Exchange(context.Context, []byte, TokenIdentity, func(context.Context, Credential) error) error
}

// Broker performs the delivery owner's federation step. The protected Vault
// route independently checks authorization for each exact read.
type Broker struct {
	installationID, clusterID string
	reviewer                  reviewer
	token                     exchanger
	observe                   ObserveApproval
}

// NewBroker pins the installation and the cluster served by the configured
// Kubernetes reviewer and approval source.
func NewBroker(installationID, clusterID string, reviewer *TokenReviewer, token *TokenClient, observe ObserveApproval) (*Broker, error) {
	if !jwsv1.ValidID(installationID) || !jwsv1.ValidID(clusterID) || reviewer == nil || reviewer.transport == nil ||
		token == nil || token.Issuer() == "" || token.Audience() == "" ||
		token.Issuer() == token.Audience() || observe == nil {
		return nil, ErrApprovalUnavailable
	}
	return &Broker{installationID: installationID, clusterID: clusterID, reviewer: reviewer, token: token, observe: observe}, nil
}

// WithCredential checks both assertions against the same Pod. It rechecks the
// exact approval after exchanging the federation assertion once. The callback
// runs inside the credential's lifetime and must keep all credential use local
// to this request. Each Vault invocation needs its own exact operation proof.
func (b *Broker) WithCredential(ctx context.Context, query ApprovalQuery, profileAssertion, federationAssertion []byte,
	use func(context.Context, Approval, Credential) error) error {
	if b == nil || b.reviewer == nil || b.token == nil || b.observe == nil || use == nil || ctx == nil || ctx.Err() != nil {
		return ErrApprovalUnavailable
	}
	if !validReviewDNS(query.PodName) || !jwsv1.ValidJTI(query.PodUID) || !jwsv1.ValidID(query.ProfileID) ||
		!workloaddelivery.ValidMaterialDigest(query.LaunchPlanDigest) || !workloaddelivery.ValidMaterialDigest(query.MaterialDigest) ||
		len(profileAssertion) > maxReviewBearer || !reviewJWT.Match(profileAssertion) ||
		len(federationAssertion) > maxReviewBearer || !reviewJWT.Match(federationAssertion) {
		return ErrApprovalDenied
	}
	profileAssertion = bytes.Clone(profileAssertion)
	federationAssertion = bytes.Clone(federationAssertion)
	defer clear(profileAssertion)
	defer clear(federationAssertion)
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	approved, err := b.readApproval(ctx, query)
	if err != nil {
		return err
	}
	pod := PodBinding{
		Namespace: approved.Scope.AccountID, ServiceAccount: approved.Scope.ApplicationID,
		ServiceAccountUID: approved.Scope.ServiceAccountUID, PodName: query.PodName, PodUID: query.PodUID,
	}
	profile, err := b.reviewer.Review(ctx, profileAssertion, approved.ProfileTokenAudience, pod)
	if err != nil {
		return err
	}
	federation, err := b.reviewer.Review(ctx, federationAssertion, b.token.Issuer(), pod)
	if err != nil {
		return err
	}
	if profile.JWTID == "" || federation.JWTID == "" || profile.JWTID == federation.JWTID {
		return ErrApprovalDenied
	}
	deadline, _ := ctx.Deadline()
	for _, expires := range []time.Time{profile.ExpiresAt, federation.ExpiresAt} {
		if expires.Before(deadline) {
			deadline = expires
		}
	}
	if !time.Now().Before(deadline) {
		return ErrApprovalDenied
	}
	ctx, cancelAssertions := context.WithDeadline(ctx, deadline)
	defer cancelAssertions()
	return b.token.Exchange(ctx, federationAssertion, TokenIdentity{
		ServiceAccountID: approved.ServiceAccountID, ClientID: approved.ClientID, AccountID: approved.Scope.AccountID,
		Deadline: deadline, AssertionExpiresAt: federation.ExpiresAt,
	}, func(ctx context.Context, credential Credential) error {
		current, err := b.readApproval(ctx, query)
		if err != nil {
			return err
		}
		if current != approved || !time.Now().Before(credential.ExpiresAt) {
			return ErrApprovalDenied
		}
		return use(ctx, approved, credential)
	})
}

func (b *Broker) readApproval(ctx context.Context, query ApprovalQuery) (Approval, error) {
	approval, err := b.observe(ctx, query)
	if err != nil || ctx.Err() != nil {
		return Approval{}, ErrApprovalUnavailable
	}
	if approval == nil || approval.Query != query || !approval.Scope.Valid() || approval.Scope.InstallationID != b.installationID ||
		approval.Scope.ClusterID != b.clusterID || approval.Scope.ProfileID != query.ProfileID ||
		approval.Scope.LaunchPlanDigest != query.LaunchPlanDigest || !jwsv1.ValidID(approval.FenceTargetID) || !jwsv1.ValidJTI(approval.AuditID) ||
		!jwsv1.ValidJTI(approval.PodOwnerUID) || !jwsv1.ValidJTI(approval.RootControllerUID) ||
		!workloaddelivery.ValidMaterialDigest(approval.ACLDigest) || !approval.Projection.Valid() || !jwsv1.ValidID(approval.ServiceAccountID) ||
		!jwsv1.ValidID(approval.ClientID) || approval.VaultAudience != b.token.Audience() || approval.ProfileTokenAudience == "" ||
		approval.ProfileTokenAudience == b.token.Issuer() || approval.ProfileTokenAudience == approval.VaultAudience {
		return Approval{}, ErrApprovalDenied
	}
	return *approval, nil
}

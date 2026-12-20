// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

var (
	ErrApprovalDenied      = errors.New("workload delivery approval does not match")
	ErrApprovalUnavailable = errors.New("workload delivery approval unavailable")
)

// ApprovalQuery identifies a Pod and its sealed delivery plan. It carries no
// tenant, Vault paths or permissions asserted by the requesting Pod.
type ApprovalQuery = workloadgrant.ApprovalQuery

// Approval records the independently observed Pod birth, immutable plan, and
// applied ACL. All fields originate in the installed owner's trusted readers.
type Approval = workloadgrant.Approval

// ObserveDelivery checks the current fence and applied ACL, then verifies the
// live Pod and owner chain against the sealed plan and the authenticated Pod
// CREATE event. It works before the application starts. A missing or mismatched
// approval returns nil. A dependency failure returns an error.
type ObserveDelivery func(context.Context, ApprovalQuery) (*DeliveryApproval, error)

type reviewer interface {
	Review(context.Context, []byte, string, PodBinding) (ReviewedToken, error)
}

type podAssertionReviews struct {
	pod                                 PodBinding
	profileAudience, federationAudience string
	expiresAt, federationExpiresAt      time.Time
}

func reviewPodAssertions(ctx context.Context, r reviewer, pod PodBinding, profileAssertion, federationAssertion []byte,
	profileAudience, federationAudience string,
) (podAssertionReviews, error) {
	if diagnostic, ok := ctx.Value(prepareFailureKey{}).(*prepareDiagnostic); ok {
		started := time.Now()
		defer func() { diagnostic.tokenReview = time.Since(started) }()
	}
	profile, err := r.Review(ctx, profileAssertion, profileAudience, pod)
	if err != nil {
		return podAssertionReviews{}, err
	}
	federation, err := r.Review(ctx, federationAssertion, federationAudience, pod)
	if err != nil {
		return podAssertionReviews{}, err
	}
	expires := earlierTokenDeadline(profile.ExpiresAt, federation.ExpiresAt)
	if profile.JWTID == "" || federation.JWTID == "" || profile.JWTID == federation.JWTID || !time.Now().Before(expires) {
		return podAssertionReviews{}, ErrApprovalDenied
	}
	return podAssertionReviews{pod: pod, profileAudience: profileAudience, federationAudience: federationAudience,
		expiresAt: expires, federationExpiresAt: federation.ExpiresAt}, nil
}

type exchanger interface {
	Issuer() string
	Audience() string
	Exchange(context.Context, []byte, TokenIdentity, func(context.Context, Credential) error) error
	revalidate(context.Context, access.Actor) error
}

// Broker performs the delivery owner's federation step. The protected Vault
// route independently checks authorization for each exact read.
type Broker struct {
	installationID, clusterID string
	reviewer                  reviewer
	token                     exchanger
	observe                   ObserveDelivery
}

// NewBroker pins the installation and the cluster served by the configured
// Kubernetes reviewer and approval source.
func NewBroker(installationID, clusterID string, reviewer *TokenReviewer, token *TokenClient, observe ObserveDelivery) (*Broker, error) {
	if !jwsv1.ValidID(installationID) || !jwsv1.ValidID(clusterID) || reviewer == nil || reviewer.transport == nil ||
		token == nil || token.Issuer() == "" || token.Audience() == "" ||
		token.Issuer() == token.Audience() || observe == nil {
		return nil, ErrApprovalUnavailable
	}
	return &Broker{installationID: installationID, clusterID: clusterID, reviewer: reviewer, token: token, observe: observe}, nil
}

// withApproval checks both assertions against the Pod and rechecks its exact
// approval and bindings before handing them to the caller. It checks database
// approvals again after the callback completes its reads. Empty approved sets
// need no exchange, so only that callback receives a zero credential.
func (b *Broker) withApproval(ctx context.Context, query ApprovalQuery, profileAssertion, federationAssertion []byte,
	reviews *podAssertionReviews, use func(context.Context, DeliveryApproval, Credential) error) error {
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
	nativeDeployment := reviews != nil
	budget := workloaddelivery.MaxPrepareDuration
	if nativeDeployment {
		// Only native Prepare enters with both Pod assertions already reviewed.
		budget = workloaddelivery.MaxDeploymentPrepareDuration
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	approved, err := b.readPrepareApproval(ctx, query, prepareStageOpeningApproval)
	if err != nil {
		return err
	}
	pod := PodBinding{
		Namespace: approved.Scope.AccountID, ServiceAccount: approved.Scope.ApplicationID,
		ServiceAccountUID: approved.Scope.ServiceAccountUID, PodName: query.PodName, PodUID: query.PodUID,
	}
	if reviews == nil {
		checked, err := reviewPodAssertions(ctx, b.reviewer, pod, profileAssertion, federationAssertion, approved.ProfileTokenAudience, b.token.Issuer())
		if err != nil {
			recordPrepareFailure(ctx, prepareStageTokenReview)
			return err
		}
		reviews = &checked
	}
	if reviews.pod != pod || reviews.profileAudience != approved.ProfileTokenAudience || reviews.federationAudience != b.token.Issuer() {
		recordPrepareFailure(ctx, prepareStageTokenReview)
		return ErrApprovalDenied
	}
	deadline, _ := ctx.Deadline()
	deadline = earlierTokenDeadline(deadline, reviews.expiresAt)
	if !approved.enrollmentExpiresAt.IsZero() {
		deadline = earlierTokenDeadline(deadline, approved.enrollmentExpiresAt)
	}
	if !time.Now().Before(deadline) {
		recordPrepareFailure(ctx, prepareStageCredentialRecheck)
		return ErrApprovalDenied
	}
	ctx, cancelAssertions := context.WithDeadline(ctx, deadline)
	defer cancelAssertions()
	database := hasDatabaseBindings(approved.Bindings)
	confirm := func(ctx context.Context, credential Credential, expiresAt time.Time) error {
		current, err := b.confirmPrepareApproval(ctx, approved, prepareStageClosingApproval)
		if database && nativeDeployment && errors.Is(err, ErrApprovalUnavailable) && hasPrepareRetryTime(ctx, expiresAt) {
			// The closing approval is read-only and precedes every Guard request.
			// The original exchange still bounds this retry.
			if diagnostic, ok := ctx.Value(prepareFailureKey{}).(*prepareDiagnostic); ok {
				diagnostic.failure.Store(nil)
			}
			current, err = b.confirmPrepareApproval(ctx, approved, prepareStageClosingApproval)
		}
		if err != nil {
			return err
		}
		if ctx.Err() != nil || !time.Now().Before(expiresAt) {
			recordPrepareFailure(ctx, prepareStageCredentialRecheck)
			return ErrApprovalDenied
		}
		if err := use(ctx, current, credential); err != nil {
			return err
		}
		if current.jobMigration.Selection.Valid() {
			_, err := b.confirmPrepareApproval(ctx, approved, prepareStageReleaseApproval)
			return err
		}
		if !database {
			return nil
		}
		// Guard receipts are held until the same approval and every binding
		// are observed live after all reads have completed.
		if _, err := b.confirmPrepareApproval(ctx, approved, prepareStageReleaseApproval); err != nil {
			return err
		}
		release, cancelRelease := context.WithDeadline(ctx, earlierTokenDeadline(expiresAt, time.Now().Add(vaultkv.MaxOperationTime)))
		defer cancelRelease()
		if err := b.token.revalidate(release, credential.Actor); err != nil {
			recordPrepareFailure(ctx, prepareStageCredentialRecheck)
			return err
		}
		releaseUntil, _ := release.Deadline()
		if release.Err() != nil || !time.Now().Before(releaseUntil) {
			recordPrepareFailure(ctx, prepareStageCredentialRecheck)
			return ErrApprovalDenied
		}
		if diagnostic, ok := ctx.Value(prepareFailureKey{}).(*prepareDiagnostic); ok {
			diagnostic.releaseUntil = releaseUntil
		}
		return nil
	}
	if len(approved.Bindings) == 0 {
		return confirm(ctx, Credential{}, deadline)
	}
	var receivedCredential bool
	exchangeStarted := time.Now()
	err = b.token.Exchange(ctx, federationAssertion, TokenIdentity{
		ServiceAccountID: approved.ServiceAccountID, ClientID: approved.ClientID, AccountID: approved.Scope.AccountID,
		Deadline: deadline, AssertionExpiresAt: reviews.federationExpiresAt,
	}, func(ctx context.Context, credential Credential) error {
		// Exchange invokes the callback synchronously. Stop the timer before
		// the second approval and the protected reads begin.
		if diagnostic, ok := ctx.Value(prepareFailureKey{}).(*prepareDiagnostic); ok {
			diagnostic.exchange = time.Since(exchangeStarted)
		}
		receivedCredential = true
		return confirm(ctx, credential, credential.ExpiresAt)
	})
	if err != nil && !receivedCredential {
		recordPrepareFailure(ctx, prepareStageTokenExchange)
	}
	return err
}

func hasPrepareRetryTime(ctx context.Context, expiresAt time.Time) bool {
	if deadline, ok := ctx.Deadline(); ok {
		expiresAt = earlierTokenDeadline(expiresAt, deadline)
	}
	return ctx.Err() == nil && time.Until(expiresAt) > vaultkv.MaxOperationTime
}

func (b *Broker) confirmPrepareApproval(ctx context.Context, expected DeliveryApproval, stage prepareStage) (DeliveryApproval, error) {
	current, err := b.readPrepareApproval(ctx, expected.Query, stage)
	if err != nil {
		return DeliveryApproval{}, err
	}
	if current.Approval != expected.Approval || current.enrollmentExpiresAt != expected.enrollmentExpiresAt ||
		current.jobMigration != expected.jobMigration ||
		!slices.Equal(current.Bindings, expected.Bindings) {
		recordPrepareFailure(ctx, prepareStageApprovalChanged)
		return DeliveryApproval{}, ErrApprovalDenied
	}
	return current, nil
}

func (b *Broker) readPrepareApproval(ctx context.Context, query ApprovalQuery, stage prepareStage) (DeliveryApproval, error) {
	diagnostic, ok := ctx.Value(prepareFailureKey{}).(*prepareDiagnostic)
	if !ok {
		return b.readApproval(ctx, query)
	}
	ctx = context.WithValue(ctx, prepareApprovalKey{}, stage)
	started := time.Now()
	approval, err := b.readApproval(ctx, query)
	switch stage {
	case prepareStageOpeningApproval:
		diagnostic.openingApproval = time.Since(started)
	case prepareStageClosingApproval:
		diagnostic.closingApproval = time.Since(started)
	}
	if err != nil {
		recordPrepareFailure(ctx, stage)
	}
	return approval, err
}

func (b *Broker) readApproval(ctx context.Context, query ApprovalQuery) (DeliveryApproval, error) {
	approval, err := b.observe(ctx, query)
	if err != nil || ctx.Err() != nil {
		if errors.Is(err, ErrApprovalDenied) {
			return DeliveryApproval{}, ErrApprovalDenied
		}
		return DeliveryApproval{}, ErrApprovalUnavailable
	}
	if approval == nil || approval.Bindings == nil || approval.Query != query || !approval.Scope.Valid() || approval.Scope.InstallationID != b.installationID ||
		approval.Scope.ClusterID != b.clusterID || approval.Scope.ProfileID != query.ProfileID ||
		approval.Scope.LaunchPlanDigest != query.LaunchPlanDigest || !jwsv1.ValidID(approval.FenceTargetID) || !jwsv1.ValidJTI(approval.AuditID) ||
		!jwsv1.ValidJTI(approval.PodOwnerUID) || !jwsv1.ValidJTI(approval.RootControllerUID) ||
		!workloaddelivery.ValidMaterialDigest(approval.ProtectedTargetsDigest) || !workloaddelivery.ValidMaterialDigest(approval.FenceInventoryDigest) ||
		!workloaddelivery.ValidMaterialDigest(approval.ACLDigest) || !approval.Projection.Valid() || !jwsv1.ValidID(approval.ServiceAccountID) ||
		!jwsv1.ValidID(approval.ClientID) || approval.VaultAudience != b.token.Audience() || approval.ProfileTokenAudience == "" ||
		approval.ProfileTokenAudience == b.token.Issuer() || approval.ProfileTokenAudience == approval.VaultAudience {
		return DeliveryApproval{}, ErrApprovalDenied
	}
	if approval.jobMigration != (JobMigrationWitness{}) &&
		(!approval.jobMigration.valid(approval.Approval) || !approval.jobMigration.Selection.MatchesBindings(approval.Bindings)) {
		return DeliveryApproval{}, ErrApprovalDenied
	}
	verified := *approval
	verified.Bindings = slices.Clone(verified.Bindings)
	return verified, nil
}

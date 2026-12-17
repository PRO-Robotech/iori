// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// DynamicPrepareConfig installs the delivery listener for one Kubernetes cluster.
// Resolve looks up the exact current Deployment and enrollment for a reviewed
// Pod. Its observer must supply live Kubernetes, plan, CREATE and ACL evidence.
type DynamicPrepareConfig struct {
	InstallationID, ClusterID                     string
	ProfileTokenAudience, FederationTokenAudience string
	Reviewer                                      *TokenReviewer
	Routes                                        []ProtectedReadRoute
	Resolve                                       func(context.Context, PodBinding, ApprovalQuery) (ResolvedDeploymentDelivery, error)
}

// ResolvedDeploymentDelivery pins the Deployment UID and enrolled Kaname
// identity in the observer. Close releases request-local owner connections.
type ResolvedDeploymentDelivery struct {
	Observer *ApprovalObserver
	Token    *TokenClient
	Close    func()
}

// NewDynamicPrepareHandler serves the existing Prepare protocol. Only two
// successful native TokenReviews can enter installation scope resolution.
func NewDynamicPrepareHandler(cfg DynamicPrepareConfig) (http.Handler, error) {
	if !jwsv1.ValidID(cfg.InstallationID) || !jwsv1.ValidID(cfg.ClusterID) ||
		!validReviewAudience(cfg.ProfileTokenAudience) || !validReviewIssuer(cfg.FederationTokenAudience) ||
		cfg.ProfileTokenAudience == cfg.FederationTokenAudience || cfg.Reviewer == nil || cfg.Reviewer.transport == nil ||
		len(cfg.Routes) == 0 || cfg.Resolve == nil {
		return nil, ErrApprovalUnavailable
	}
	cfg.Routes = slices.Clone(cfg.Routes)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		servePrepare(w, r, workloaddelivery.MaxDeploymentPrepareDuration, cfg.prepare)
	}), nil
}

func (cfg DynamicPrepareConfig) prepare(ctx context.Context, request workloaddelivery.PrepareRequest,
) ([]workloaddelivery.Value, *workloaddelivery.JobPrepareAcknowledgement, error) {
	if request.JobPrepareVersion != 0 {
		recordPrepareFailure(ctx, prepareStageJobIssuance)
		return nil, nil, ErrApprovalDenied
	}
	pod, ok := preparePodHint(request.Pod, request.ProfileAssertion)
	if !ok {
		recordPrepareFailure(ctx, prepareStageTokenReview)
		return nil, nil, ErrTokenReviewDenied
	}
	reviews, err := reviewPodAssertions(ctx, cfg.Reviewer, pod, request.ProfileAssertion, request.FederationAssertion,
		cfg.ProfileTokenAudience, cfg.FederationTokenAudience)
	if err != nil {
		recordPrepareFailure(ctx, prepareStageTokenReview)
		return nil, nil, err
	}
	ctx, cancel := context.WithDeadline(ctx, reviews.expiresAt)
	defer cancel()
	if ctx.Err() != nil {
		recordPrepareFailure(ctx, prepareStageTokenReview)
		return nil, nil, ErrApprovalDenied
	}
	started := time.Now()
	selected, err := cfg.Resolve(ctx, pod, request.Pod)
	if diagnostic, ok := ctx.Value(prepareFailureKey{}).(*prepareDiagnostic); ok {
		diagnostic.resolve = time.Since(started)
	}
	if selected.Close != nil {
		defer selected.Close()
	}
	if err != nil {
		recordPrepareFailure(ctx, prepareStageResolve)
		return nil, nil, err
	}
	observer, token := selected.Observer, selected.Token
	if observer == nil || observer.pods == nil || observer.cfg.Key.InstallationID != cfg.InstallationID ||
		observer.cfg.ClusterID != cfg.ClusterID || observer.cfg.FederationTokenAudience != cfg.FederationTokenAudience ||
		observer.pods.namespace != pod.Namespace || observer.pods.deployment.ServiceAccountName != pod.ServiceAccount ||
		string(observer.pods.deployment.ServiceAccountUID) != pod.ServiceAccountUID {
		recordPrepareFailure(ctx, prepareStageResolve)
		return nil, nil, ErrApprovalDenied
	}
	if token.Issuer() != cfg.FederationTokenAudience ||
		!workloaddelivery.ValidFederatedAudiences(cfg.ProfileTokenAudience, cfg.FederationTokenAudience, token.Audience()) {
		recordPrepareFailure(ctx, prepareStageResolve)
		return nil, nil, ErrApprovalUnavailable
	}
	broker, err := NewBroker(cfg.InstallationID, cfg.ClusterID, cfg.Reviewer, token, func(ctx context.Context, query ApprovalQuery) (*DeliveryApproval, error) {
		return observer.observeDelivery(ctx, query, token.Audience())
	})
	if err != nil {
		recordPrepareFailure(ctx, prepareStageResolve)
		return nil, nil, err
	}
	owner, err := NewDeliveryOwner(broker, observer, cfg.Routes, nil)
	if err != nil {
		recordPrepareFailure(ctx, prepareStageResolve)
		return nil, nil, err
	}
	owner.nativeDeployment = true
	return owner.prepare(ctx, request, &reviews)
}

// The projected claim is only a locator until the reviewer authenticates it.
// Its Pod name and UID must also match the Prepare request.
func preparePodHint(query ApprovalQuery, assertion []byte) (PodBinding, bool) {
	if len(assertion) > maxReviewBearer || !reviewJWT.Match(assertion) {
		return PodBinding{}, false
	}
	claims, ok := decodeNativeReviewClaims(string(assertion))
	bound := claims.Kubernetes
	pod := PodBinding{Namespace: bound.Namespace, ServiceAccount: bound.ServiceAccount.Name,
		ServiceAccountUID: bound.ServiceAccount.UID, PodName: bound.Pod.Name, PodUID: bound.Pod.UID}
	if !ok || !pod.valid() || !ids.IsValid(pod.Namespace, "acc") || !jwsv1.ValidApplicationID(pod.ServiceAccount) ||
		!jwsv1.ValidJTI(pod.ServiceAccountUID) || claims.Subject != pod.username() ||
		pod.PodName != query.PodName || pod.PodUID != query.PodUID {
		return PodBinding{}, false
	}
	return pod, true
}

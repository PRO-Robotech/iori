// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestBrokerBindsFederationToCurrentPodApproval(t *testing.T) {
	for _, test := range []struct {
		name          string
		change        func(*Approval)
		changeBinding bool
		empty         bool
		missing       bool
		replayed      bool
		swapped       bool
		expired       bool
		want          error
	}{
		{name: "current Pod"},
		{name: "Pod birth changed", change: func(a *Approval) { a.AuditID = brokerUID("9") }, want: ErrApprovalDenied},
		{name: "namespace recreated", change: func(a *Approval) { a.Scope.NamespaceUID = brokerUID("9") }, want: ErrApprovalDenied},
		{name: "ServiceAccount recreated", change: func(a *Approval) { a.Scope.ServiceAccountUID = brokerUID("9") }, want: ErrApprovalDenied},
		{name: "environment changed", change: func(a *Approval) { a.Scope.EnvironmentID = "ien-0123456789abcdefh" }, want: ErrApprovalDenied},
		{name: "assignment changed", change: func(a *Approval) { a.Scope.AssignmentGeneration = "3" }, want: ErrApprovalDenied},
		{name: "fence inventory changed", change: func(a *Approval) { a.FenceInventoryDigest = "sha256:" + strings.Repeat("b", 64) }, want: ErrApprovalDenied},
		{name: "cluster differs", change: func(a *Approval) { a.Scope.ClusterID = "cluster-b" }, want: ErrApprovalDenied},
		{name: "ACL reapplied", change: func(a *Approval) { a.Projection.Revision = "2" }, want: ErrApprovalDenied},
		{name: "bindings changed under the same approval", changeBinding: true, want: ErrApprovalDenied},
		{name: "same credential ID", replayed: true, want: ErrApprovalDenied},
		{name: "wrong audience", swapped: true, want: ErrTokenReviewDenied},
		{name: "expired projection", expired: true, want: ErrApprovalDenied},
		{name: "approved empty set", empty: true},
		{name: "empty set differs from missing bindings", empty: true, missing: true, want: ErrApprovalDenied},
		{name: "empty set requires unchanged ACL", empty: true, change: func(a *Approval) { a.Projection.Revision = "2" }, want: ErrApprovalDenied},
		{name: "empty set gained a binding", empty: true, changeBinding: true, want: ErrApprovalDenied},
		{name: "empty set with wrong audience", empty: true, swapped: true, want: ErrTokenReviewDenied},
		{name: "empty set with expired projection", empty: true, expired: true, want: ErrApprovalDenied},
	} {
		t.Run(test.name, func(t *testing.T) {
			approval := brokerApproval()
			binding := workloaddelivery.Binding{Reference: workloaddelivery.Reference{Path: "kv/data/scoped/version", Version: "1"},
				Kind: "config", Key: "value", FileName: "binding"}
			reads := 0
			var reviews atomic.Int32
			validUntil := time.Now().Add(time.Minute)
			broker := &Broker{
				installationID: "install-a", clusterID: "cluster-a",
				observe: func(_ context.Context, q ApprovalQuery) (*DeliveryApproval, error) {
					reads++
					if q != approval.Query {
						t.Fatal("approval lookup did not select the exact Pod and launch plan")
					}
					current := DeliveryApproval{Approval: approval, Bindings: []workloaddelivery.Binding{binding}}
					if test.empty {
						current.Bindings = []workloaddelivery.Binding{}
					}
					if test.missing {
						current.Bindings = nil
					}
					if reads == 2 && test.change != nil {
						test.change(&current.Approval)
					}
					if reads == 2 && test.changeBinding {
						changed := binding
						changed.Key = "other"
						current.Bindings = []workloaddelivery.Binding{changed}
					}
					return &current, nil
				},
				reviewer: brokerReviewFunc(func(_ context.Context, assertion []byte, audience string, pod PodBinding) (ReviewedToken, error) {
					reviews.Add(1)
					if pod != (PodBinding{Namespace: approval.Scope.AccountID, ServiceAccount: approval.Scope.ApplicationID,
						ServiceAccountUID: approval.Scope.ServiceAccountUID, PodName: approval.Query.PodName, PodUID: approval.Query.PodUID}) {
						t.Error("review did not receive the exact Pod and ServiceAccount identity")
						return ReviewedToken{}, ErrTokenReviewDenied
					}
					switch audience {
					case approval.ProfileTokenAudience:
						if string(assertion) != "profile.jwt.sig" {
							return ReviewedToken{}, ErrTokenReviewDenied
						}
						expires := validUntil
						if test.expired {
							expires = time.Now().Add(-time.Second)
						}
						return ReviewedToken{JWTID: brokerUID("6"), ExpiresAt: expires}, nil
					case "https://kaname.test":
						if string(assertion) != "federation.jwt.sig" {
							return ReviewedToken{}, ErrTokenReviewDenied
						}
						id := brokerUID("7")
						if test.replayed {
							id = brokerUID("6")
						}
						return ReviewedToken{JWTID: id, ExpiresAt: validUntil}, nil
					default:
						t.Errorf("unexpected audience %q", audience)
						return ReviewedToken{}, ErrTokenReviewDenied
					}
				}),
			}
			exchanges := 0
			broker.token = brokerExchangeFunc(func(ctx context.Context, assertion []byte, identity TokenIdentity, use func(context.Context, Credential) error) error {
				exchanges++
				deadline, _ := ctx.Deadline()
				if string(assertion) != "federation.jwt.sig" || identity != (TokenIdentity{ServiceAccountID: approval.ServiceAccountID,
					ClientID: approval.ClientID, AccountID: approval.Scope.AccountID, Deadline: deadline, AssertionExpiresAt: validUntil}) ||
					!deadline.Before(validUntil) {
					t.Fatal("exchange did not receive the pinned identity and bounded attempt")
				}
				return use(ctx, Credential{ExpiresAt: deadline})
			})
			profile, federation := []byte("profile.jwt.sig"), []byte("federation.jwt.sig")
			if test.swapped {
				profile, federation = federation, profile
			}
			used := false
			err := broker.withApproval(t.Context(), approval.Query, profile, federation,
				func(_ context.Context, current DeliveryApproval, credential Credential) error {
					if current.Approval != approval || reads != 2 {
						t.Fatal("delivery did not receive rechecked approval")
					}
					if test.empty {
						if current.Bindings == nil || len(current.Bindings) != 0 || credential != (Credential{}) || reviews.Load() != 2 {
							t.Fatal("empty preparation did not receive the authenticated empty set without an OAuth credential")
						}
					} else if len(current.Bindings) != 1 || current.Bindings[0] != binding || credential.ExpiresAt.IsZero() {
						t.Fatal("delivery did not receive its rechecked binding and OAuth credential")
					}
					used = true
					return nil
				})
			wantExchanges := 1
			if test.empty || test.replayed || test.swapped || test.expired {
				wantExchanges = 0
			}
			if !errors.Is(err, test.want) || used != (test.want == nil) || exchanges != wantExchanges {
				t.Fatalf("got error %v, used=%t, exchanges=%d, want error %v, used=%t, exchanges=%d",
					err, used, exchanges, test.want, test.want == nil, wantExchanges)
			}
		})
	}
}

func TestBrokerTokenReviewsOverlapAndDrainOnDenial(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	started, drained := make(chan struct{}), make(chan struct{})
	b := &Broker{token: brokerExchangeFunc(nil), reviewer: brokerReviewFunc(func(ctx context.Context, _ []byte,
		audience string, _ PodBinding,
	) (ReviewedToken, error) {
		if audience == "https://kaname.test" {
			close(started)
			<-ctx.Done()
			close(drained)
			return ReviewedToken{}, ErrTokenReviewUnavailable
		}
		select {
		case <-started:
			return ReviewedToken{}, ErrTokenReviewDenied
		case <-ctx.Done():
			return ReviewedToken{}, ErrTokenReviewUnavailable
		}
	})}
	profile, federation, err := b.reviewAssertions(ctx, PodBinding{}, "https://profile.test", nil, nil)
	if !errors.Is(err, ErrTokenReviewDenied) || profile != (ReviewedToken{}) || federation != (ReviewedToken{}) {
		t.Fatalf("reviews returned %v, %v, %v", profile, federation, err)
	}
	select {
	case <-drained:
	default:
		t.Fatal("reviewAssertions returned with the federation review still running")
	}
}

func brokerUID(last string) string { return "00000000-0000-4000-8000-00000000000" + last }

func brokerApproval() Approval {
	digest := "sha256:" + strings.Repeat("a", 64)
	return Approval{
		Query: ApprovalQuery{PodName: "app-pod", PodUID: brokerUID("1"), ProfileID: "profile-1", LaunchPlanDigest: digest, MaterialDigest: digest},
		Scope: workloaddelivery.Scope{InstallationID: "install-a", ClusterID: "cluster-a", AccountID: "account-a", ProjectID: "project-a",
			ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-0123456789abcdefg", ComponentID: "web",
			NamespaceUID: brokerUID("2"), ServiceAccountUID: brokerUID("3"), ProfileID: "profile-1", ProfileDigest: digest,
			LaunchPlanDigest: digest, VaultNamespace: "site-a", AssignmentGeneration: "1", Revision: "2"},
		AuditID: brokerUID("4"), PodOwnerUID: brokerUID("5"), RootControllerUID: brokerUID("8"), FenceTargetID: "owner-a", ACLDigest: digest,
		ProtectedTargetsDigest: digest, FenceInventoryDigest: digest,
		Projection:           vaultgrant.AppliedProjection{Revision: "1", Digest: digest},
		ProfileTokenAudience: "https://delivery.test/profiles/profile-1", VaultAudience: "https://vault.test",
		ServiceAccountID: "sva-a", ClientID: "federation-key-a",
	}
}

type brokerReviewFunc func(context.Context, []byte, string, PodBinding) (ReviewedToken, error)

func (f brokerReviewFunc) Review(ctx context.Context, jwt []byte, aud string, pod PodBinding) (ReviewedToken, error) {
	return f(ctx, jwt, aud, pod)
}

type brokerExchangeFunc func(context.Context, []byte, TokenIdentity, func(context.Context, Credential) error) error

func (f brokerExchangeFunc) Issuer() string   { return "https://kaname.test" }
func (f brokerExchangeFunc) Audience() string { return "https://vault.test" }
func (f brokerExchangeFunc) Exchange(ctx context.Context, jwt []byte, identity TokenIdentity, use func(context.Context, Credential) error) error {
	return f(ctx, jwt, identity, use)
}

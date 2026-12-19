// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestBrokerReobservesCompleteDatabaseApprovalBeforeRelease(t *testing.T) {
	for _, test := range []struct {
		name    string
		job     bool
		change  func(*DeliveryApproval)
		revoked bool
	}{
		{name: "Deployment keeps its enrollment"},
		{name: "Job keeps its exact approval", job: true},
		{name: "Deployment enrollment changed", change: func(a *DeliveryApproval) { a.enrollmentExpiresAt = a.enrollmentExpiresAt.Add(time.Minute) }},
		{name: "Job database pin changed", job: true, change: func(a *DeliveryApproval) { a.Bindings[0].DatabaseBindingDigest = provenanceDigest("8") }},
		{name: "Job managed binding also must stay current", job: true, change: func(a *DeliveryApproval) { a.Bindings[1].Key = "other" }},
		{name: "Job applied projection changed", job: true, change: func(a *DeliveryApproval) { a.Projection.Revision = "9" }},
		{name: "OAuth revoked during release approval", revoked: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			approval := brokerApproval()
			if test.job {
				approval = issuanceJobApproval()
			}
			bindings := []workloaddelivery.Binding{
				{Reference: workloaddelivery.Reference{Path: "db/data/scoped/version", Version: "1"},
					Kind: "database", Key: "dsn", FileName: "database", DatabaseBindingDigest: provenanceDigest("7")},
				{Reference: workloaddelivery.Reference{Path: "kv/data/scoped/config", Version: "1"},
					Kind: "config", Key: "value", FileName: "config"},
			}
			expiresAt := time.Now().Add(time.Minute)
			actor := access.Actor{SubjectID: "service_account:" + approval.ServiceAccountID, ClientID: approval.ClientID,
				AccountID: approval.Scope.AccountID, ExpiresAt: expiresAt}
			var reads, checks int
			var allValuesRead bool
			broker := issuanceBroker(approval, &bindings, brokerReleaseExchange{
				brokerExchangeFunc: func(ctx context.Context, _ []byte, _ TokenIdentity, use func(context.Context, Credential) error) error {
					return use(ctx, Credential{Actor: actor, ExpiresAt: expiresAt})
				},
				check: func(ctx context.Context, got access.Actor) error {
					checks++
					deadline, ok := ctx.Deadline()
					if reads != 3 || !allValuesRead || got != actor || !ok || time.Until(deadline) > vaultkv.MaxOperationTime {
						t.Fatal("the original OAuth actor was not revalidated after readback within the release window")
					}
					if test.revoked {
						return access.ErrUnauthenticated
					}
					return ctx.Err()
				},
			})
			observe := broker.observe
			broker.observe = func(ctx context.Context, query ApprovalQuery) (*DeliveryApproval, error) {
				reads++
				current, err := observe(ctx, query)
				current.Bindings = append([]workloaddelivery.Binding(nil), current.Bindings...)
				if !test.job {
					current.enrollmentExpiresAt = expiresAt
				}
				if reads == 3 {
					if !allValuesRead {
						t.Fatal("the final approval check ran before all protected reads finished")
					}
					if test.change != nil {
						test.change(current)
					}
				}
				return current, err
			}
			diagnostic := new(prepareDiagnostic)
			ctx := context.WithValue(t.Context(), prepareFailureKey{}, diagnostic)
			err := broker.withApproval(ctx, approval.Query, []byte("profile.jwt.sig"), []byte("federation.jwt.sig"), nil,
				func(_ context.Context, current DeliveryApproval, _ Credential) error {
					if reads != 2 || len(current.Bindings) != len(bindings) {
						t.Fatal("the reads did not start with the full twice-approved plan")
					}
					allValuesRead = true
					return nil
				})
			if reads != 3 {
				t.Fatalf("expected two approvals and a post-read check, got %d", reads)
			}
			switch {
			case test.change != nil:
				if err != ErrApprovalDenied || !diagnostic.releaseUntil.IsZero() || checks != 0 {
					t.Fatalf("the broker released a changed database approval: %v", err)
				}
			case test.revoked:
				if !errors.Is(err, access.ErrUnauthenticated) || !diagnostic.releaseUntil.IsZero() || checks != 1 {
					t.Fatalf("the broker released a credential revoked during the final readback: %v", err)
				}
			default:
				if err != nil || !time.Now().Before(diagnostic.releaseUntil) || diagnostic.releaseUntil.After(expiresAt) ||
					time.Until(diagnostic.releaseUntil) > vaultkv.MaxOperationTime || checks != 1 {
					t.Fatalf("the broker did not release the exact approval on a bounded lease: %v", err)
				}
			}
		})
	}
}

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
		exchangeErr   error
		observeStage  prepareStage
		observeErr    error
		want          error
		wantStage     prepareStage
	}{
		{name: "current Pod"},
		{name: "Pod birth changed", change: func(a *Approval) { a.AuditID = brokerUID("9") }, want: ErrApprovalDenied, wantStage: prepareStageApprovalChanged},
		{name: "namespace recreated", change: func(a *Approval) { a.Scope.NamespaceUID = brokerUID("9") }, want: ErrApprovalDenied, wantStage: prepareStageApprovalChanged},
		{name: "ServiceAccount recreated", change: func(a *Approval) { a.Scope.ServiceAccountUID = brokerUID("9") }, want: ErrApprovalDenied, wantStage: prepareStageApprovalChanged},
		{name: "environment changed", change: func(a *Approval) { a.Scope.EnvironmentID = "ien-0123456789abcdefh" }, want: ErrApprovalDenied, wantStage: prepareStageApprovalChanged},
		{name: "assignment changed", change: func(a *Approval) { a.Scope.AssignmentGeneration = "3" }, want: ErrApprovalDenied, wantStage: prepareStageApprovalChanged},
		{name: "fence inventory changed", change: func(a *Approval) { a.FenceInventoryDigest = "sha256:" + strings.Repeat("b", 64) }, want: ErrApprovalDenied, wantStage: prepareStageApprovalChanged},
		{name: "cluster differs", change: func(a *Approval) { a.Scope.ClusterID = "cluster-b" }, want: ErrApprovalDenied, wantStage: prepareStageClosingApproval},
		{name: "ACL reapplied", change: func(a *Approval) { a.Projection.Revision = "2" }, want: ErrApprovalDenied, wantStage: prepareStageApprovalChanged},
		{name: "bindings changed under the same approval", changeBinding: true, want: ErrApprovalDenied, wantStage: prepareStageApprovalChanged},
		{name: "same credential ID", replayed: true, want: ErrApprovalDenied, wantStage: prepareStageTokenReview},
		{name: "wrong audience", swapped: true, want: ErrTokenReviewDenied, wantStage: prepareStageTokenReview},
		{name: "expired projection", expired: true, want: ErrApprovalDenied, wantStage: prepareStageTokenReview},
		{name: "approved empty set", empty: true},
		{name: "empty set differs from missing bindings", empty: true, missing: true, want: ErrApprovalDenied, wantStage: prepareStageOpeningApproval},
		{name: "empty set requires unchanged ACL", empty: true, change: func(a *Approval) { a.Projection.Revision = "2" }, want: ErrApprovalDenied, wantStage: prepareStageApprovalChanged},
		{name: "empty set gained a binding", empty: true, changeBinding: true, want: ErrApprovalDenied, wantStage: prepareStageApprovalChanged},
		{name: "empty set with wrong audience", empty: true, swapped: true, want: ErrTokenReviewDenied, wantStage: prepareStageTokenReview},
		{name: "empty set with expired projection", empty: true, expired: true, want: ErrApprovalDenied, wantStage: prepareStageTokenReview},
		{name: "issuer refused the assertion", exchangeErr: access.ErrUnauthenticated, want: access.ErrUnauthenticated, wantStage: prepareStageTokenExchange},
		{name: "issuer unavailable", exchangeErr: access.ErrUnavailable, want: access.ErrUnavailable, wantStage: prepareStageTokenExchange},
		{name: "closing ACL mismatch", observeStage: prepareStageClosingProjection, want: ErrApprovalDenied, wantStage: prepareStageClosingProjection},
		{name: "closing ACL reader unavailable", observeStage: prepareStageClosingProjection, observeErr: ErrApprovalUnavailable,
			want: ErrApprovalUnavailable, wantStage: prepareStageClosingProjection},
	} {
		t.Run(test.name, func(t *testing.T) {
			approval := brokerApproval()
			binding := workloaddelivery.Binding{Reference: workloaddelivery.Reference{Path: "kv/data/scoped/version", Version: "1"},
				Kind: "config", Key: "value", FileName: "binding"}
			reads, reviews := 0, 0
			validUntil := time.Now().Add(time.Minute)
			broker := &Broker{
				installationID: "install-a", clusterID: "cluster-a",
				observe: func(ctx context.Context, q ApprovalQuery) (*DeliveryApproval, error) {
					reads++
					if q != approval.Query {
						t.Fatal("approval lookup did not select the exact Pod and launch plan")
					}
					if reads == 2 && test.observeStage != "" {
						recordPrepareFailure(ctx, test.observeStage)
						return nil, test.observeErr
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
					reviews++
					if pod != (PodBinding{Namespace: approval.Scope.AccountID, ServiceAccount: approval.Scope.ApplicationID,
						ServiceAccountUID: approval.Scope.ServiceAccountUID, PodName: approval.Query.PodName, PodUID: approval.Query.PodUID}) {
						t.Fatal("review did not receive the exact Pod and ServiceAccount identity")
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
						t.Fatalf("unexpected audience %q", audience)
						return ReviewedToken{}, nil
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
				if test.exchangeErr != nil {
					return test.exchangeErr
				}
				return use(ctx, Credential{ExpiresAt: deadline})
			})
			profile, federation := []byte("profile.jwt.sig"), []byte("federation.jwt.sig")
			if test.swapped {
				profile, federation = federation, profile
			}
			used := false
			diagnostic := new(prepareDiagnostic)
			ctx := context.WithValue(t.Context(), prepareFailureKey{}, diagnostic)
			err := broker.withApproval(ctx, approval.Query, profile, federation, nil,
				func(_ context.Context, current DeliveryApproval, credential Credential) error {
					if current.Approval != approval || reads != 2 {
						t.Fatal("delivery did not receive rechecked approval")
					}
					if test.empty {
						if current.Bindings == nil || len(current.Bindings) != 0 || credential != (Credential{}) || reviews != 2 {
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
			wantReads := 2
			switch test.wantStage {
			case prepareStageOpeningApproval, prepareStageTokenReview, prepareStageTokenExchange:
				wantReads = 1
			}
			if !errors.Is(err, test.want) || used != (test.want == nil) || exchanges != wantExchanges || reads != wantReads {
				t.Fatalf("got error %v, used=%t, exchanges=%d, reads=%d, want error %v, used=%t, exchanges=%d, reads=%d",
					err, used, exchanges, reads, test.want, test.want == nil, wantExchanges, wantReads)
			}
			var stage prepareStage
			if got := diagnostic.failure.Load(); got != nil {
				stage = got.stage
				if test.observeStage != "" && got.approval != prepareStageClosingApproval {
					t.Fatalf("nested failure was recorded during %q, want closing approval", got.approval)
				}
			}
			if stage != test.wantStage {
				t.Fatalf("got failure stage %q, want %q", stage, test.wantStage)
			}
		})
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
func (brokerExchangeFunc) revalidate(ctx context.Context, _ access.Actor) error { return ctx.Err() }

type brokerReleaseExchange struct {
	brokerExchangeFunc
	check func(context.Context, access.Actor) error
}

func (e brokerReleaseExchange) revalidate(ctx context.Context, actor access.Actor) error {
	return e.check(ctx, actor)
}

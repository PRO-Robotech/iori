// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

var summaryTestAddress = store.Address{
	AccountID: "acc-00000000000000001", ProjectID: "prj-00000000000000001",
	ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001",
}

type summaryTestAuthority struct {
	access.Authority
	check func(access.Actor, string, string) (bool, error)
}

func (a summaryTestAuthority) Check(_ context.Context, actor access.Actor, object, relation string) (bool, error) {
	return a.check(actor, object, relation)
}

type summaryTestRegistration func(store.Address) (bool, error)

func (f summaryTestRegistration) Confirmed(_ context.Context, address store.Address) (bool, error) {
	return f(address)
}

type summaryTestRepository struct {
	Repository
	locate   func(string) (store.Environment, error)
	metadata func(store.Address) (store.Environment, error)
	full     func(store.Address) (store.Environment, *store.Snapshot, error)
}

func (r summaryTestRepository) GetEnvironment(_ context.Context, id string) (store.Environment, error) {
	return r.locate(id)
}

func (r summaryTestRepository) ReadEnvironmentMetadata(_ context.Context, addr store.Address) (store.Environment, error) {
	return r.metadata(addr)
}

func (r summaryTestRepository) ReadEnvironment(_ context.Context, addr store.Address) (store.Environment, *store.Snapshot, error) {
	return r.full(addr)
}

func TestGetEnvironmentSummary(t *testing.T) {
	address := summaryTestAddress
	keys, err := NewPreconditionKeys("pre", map[string][]byte{"pre": make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name                  string
		full, summary         bool
		serviceAccount        bool
		pending, unregistered bool
		unconfirmedMetadata   bool
		noMetadataRepository  bool
		forceLimit            bool
		fullErr, summaryErr   error
		registrationErr       error
		metadataErr           error
		current               *store.Snapshot
		wantState             string
		wantCode              codes.Code
		wantEvents            []string
	}{
		{name: "metadata only", summary: true, wantState: "restricted",
			wantEvents: []string{readEnvironment, readEnvironmentSummary, "locate", "register", "quota", "metadata"}},
		{name: "full access wins with no saved spec", full: true, summary: true, wantState: "absent",
			wantEvents: []string{readEnvironment, "locate", "register", "quota", "full"}},
		{name: "service account retains ordinary full access", full: true, serviceAccount: true, wantState: "present",
			current:    &store.Snapshot{Revision: 7, Spec: []byte(`{"databaseRequests":[{"id":"primary","class":"postgres-small"}]}`)},
			wantEvents: []string{readEnvironment, "locate", "register", "quota", "full"}},
		{name: "service account cannot use summary access", summary: true, serviceAccount: true, wantCode: codes.NotFound,
			wantEvents: []string{readEnvironment}},
		{name: "both denied", wantCode: codes.NotFound, wantEvents: []string{readEnvironment, readEnvironmentSummary}},
		{name: "full permission authority error takes precedence", summary: true, fullErr: access.ErrUnavailable, wantCode: codes.Unavailable,
			wantEvents: []string{readEnvironment}},
		{name: "summary authority error", summaryErr: access.ErrUnauthenticated, wantCode: codes.Unauthenticated,
			wantEvents: []string{readEnvironment, readEnvironmentSummary}},
		{name: "pending is outside summary access", summary: true, pending: true, wantCode: codes.NotFound,
			wantEvents: []string{readEnvironment, readEnvironmentSummary, "locate"}},
		{name: "registration withdrawn", summary: true, unregistered: true, wantCode: codes.NotFound,
			wantEvents: []string{readEnvironment, readEnvironmentSummary, "locate", "register"}},
		{name: "registration authority unavailable", summary: true, registrationErr: access.ErrUnavailable, wantCode: codes.Unavailable,
			wantEvents: []string{readEnvironment, readEnvironmentSummary, "locate", "register"}},
		{name: "quota applies before metadata is loaded", summary: true, forceLimit: true, wantCode: codes.ResourceExhausted,
			wantEvents: []string{readEnvironment, readEnvironmentSummary, "locate", "register", "quota"}},
		{name: "metadata reader required", summary: true, noMetadataRepository: true, wantCode: codes.Unavailable,
			wantEvents: []string{readEnvironment, readEnvironmentSummary, "locate", "register", "quota"}},
		{name: "metadata lost its confirmation after locate", summary: true, unconfirmedMetadata: true, wantCode: codes.NotFound,
			wantEvents: []string{readEnvironment, readEnvironmentSummary, "locate", "register", "quota", "metadata"}},
		{name: "failed WAL confirmation does not return metadata", summary: true, metadataErr: store.ErrWALUnavailable, wantCode: codes.Unavailable,
			wantEvents: []string{readEnvironment, readEnvironmentSummary, "locate", "register", "quota", "metadata"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			actor := access.Actor{SubjectID: "user:observer", ClientID: "console"}
			if test.serviceAccount {
				actor.SubjectID = "service_account:automation"
			}
			var events []string
			meta := store.Environment{Address: address, Name: "staging", CreatedAt: time.Now(), Confirmed: !test.unconfirmedMetadata}
			authority := summaryTestAuthority{check: func(gotActor access.Actor, object, relation string) (bool, error) {
				if gotActor != actor || object != "iori_environment:"+address.EnvironmentID {
					t.Fatalf("access check changed actor or environment: %v %q", gotActor, object)
				}
				events = append(events, relation)
				switch relation {
				case readEnvironment:
					return test.full, test.fullErr
				case readEnvironmentSummary:
					return test.summary, test.summaryErr
				default:
					t.Fatalf("unexpected access check %q", relation)
					return false, nil
				}
			}}
			locate := func(id string) (store.Environment, error) {
				events = append(events, "locate")
				if id != address.EnvironmentID {
					t.Fatalf("unexpected locator target %q", id)
				}
				return store.Environment{Address: address, Name: "locator metadata", Confirmed: !test.pending}, nil
			}
			repo := summaryTestRepository{locate: locate, metadata: func(got store.Address) (store.Environment, error) {
				events = append(events, "metadata")
				if got != address {
					t.Fatalf("metadata read changed scope: %v", got)
				}
				return meta, test.metadataErr
			}, full: func(got store.Address) (store.Environment, *store.Snapshot, error) {
				events = append(events, "full")
				if got != address {
					t.Fatalf("snapshot read changed scope: %v", got)
				}
				return meta, test.current, nil
			}}
			svc := Service{repo: repo, authority: authority, preconditions: keys, rules: SpecRules{DatabaseInstallationID: "installation"},
				registration: summaryTestRegistration(func(got store.Address) (bool, error) {
					events = append(events, "register")
					if got != address {
						t.Fatalf("registration check changed scope: %v", got)
					}
					return !test.unregistered, test.registrationErr
				}),
				requestQuota: func(_ context.Context, subject string, scope store.Address, mutation bool) (time.Duration, error) {
					events = append(events, "quota")
					if subject != actor.SubjectID || scope != (store.Address{AccountID: address.AccountID, ProjectID: address.ProjectID}) || mutation {
						t.Fatalf("wrong read quota scope: %q %+v %t", subject, scope, mutation)
					}
					if test.forceLimit {
						return time.Second, nil
					}
					return 0, nil
				},
			}
			if test.noMetadataRepository {
				svc.repo = struct{ Repository }{repo}
			}
			view, err := svc.Get(WithAttempt(t.Context(), actor, "request", "", store.PublicAudience),
				&ioriv1.GetEnvironmentRequest{EnvironmentId: address.EnvironmentID})
			if status.Code(err) != test.wantCode || !slices.Equal(events, test.wantEvents) {
				t.Fatalf("result %v, events %v; want %v, %v", err, events, test.wantCode, test.wantEvents)
			}
			if err != nil {
				if view != nil {
					t.Fatalf("failed request returned %v", view)
				}
				return
			}
			if view.GetSpecState() != test.wantState || !proto.Equal(view.GetEnvironment(), environmentMessage(meta)) {
				t.Fatalf("incorrect environment view: %v", view)
			}
			if test.wantState == "restricted" {
				want := &ioriv1.EnvironmentView{Environment: environmentMessage(meta), SpecState: proto.String("restricted")}
				if !proto.Equal(view, want) {
					t.Fatalf("summary exposed more than authorized: %v", view)
				}
				return
			}
			revision, ok := keys.open(view.GetWritePrecondition(), address)
			if !ok || revision != view.GetCurrent().GetRevision() || (view.Current == nil) != (test.current == nil) {
				t.Fatalf("full read lost its expected revision or write precondition: %v", view)
			}
			if test.current != nil && (len(view.DatabaseOrderTargets) != 1 || view.DatabaseOrderTargets[0].GetSourceId() == "") {
				t.Fatalf("existing full read lost the database order target: %v", view)
			}
		})
	}
}

func TestEnvironmentSummaryDoesNotEnableOtherSpecRoutes(t *testing.T) {
	address := summaryTestAddress
	actor := access.Actor{SubjectID: "user:observer", ClientID: "console"}
	ctx := WithAttempt(t.Context(), actor, "request", "valid-idempotency-key", store.PublicAudience)
	svc := Service{history: &history{}, authority: summaryTestAuthority{check: func(got access.Actor, object, relation string) (bool, error) {
		if got != actor || object != "iori_environment:"+address.EnvironmentID {
			return false, errors.New("unexpected authorization scope")
		}
		return relation == readEnvironmentSummary, nil
	}}}
	_, validateErr := svc.ValidateSpec(ctx, &ioriv1.ValidateSpecRequest{EnvironmentId: address.EnvironmentID})
	_, replaceErr := svc.ReplaceSpec(ctx, &ioriv1.ReplaceSpecRequest{EnvironmentId: address.EnvironmentID})
	_, listErr := svc.ListSpecRevisions(ctx, &ioriv1.ListSpecRevisionsRequest{EnvironmentId: address.EnvironmentID})
	_, revisionErr := svc.GetSpecRevision(ctx, &ioriv1.GetSpecRevisionRequest{EnvironmentId: address.EnvironmentID, Revision: 1})
	for _, err := range []error{validateErr, replaceErr, listErr, revisionErr} {
		if status.Code(err) != codes.NotFound {
			t.Fatalf("summary grant changed another route's disclosure: %v", err)
		}
	}
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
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

type summaryCatalogRepository struct {
	ReservationRepository
	CatalogRepository
	app  store.Application
	scan func(store.Address, store.CatalogQuery, func([]store.Environment) (bool, error)) error
}

func (r summaryCatalogRepository) GetApplication(_ context.Context, id string) (store.Application, error) {
	if id != r.app.Address.ApplicationID {
		return store.Application{}, store.ErrNotFound
	}
	return r.app, nil
}

func (r summaryCatalogRepository) ScanEnvironments(_ context.Context, parent store.Address, q store.CatalogQuery,
	visit func([]store.Environment) (bool, error)) error {
	return r.scan(parent, q, visit)
}

type summaryCatalogAuthority struct {
	ReservationAuthority
	parent store.Address
}

func (a summaryCatalogAuthority) ApplicationConfirmed(_ context.Context, address store.Address) (bool, error) {
	return address == a.parent, nil
}

func TestListEnvironmentSummaries(t *testing.T) {
	address := summaryTestAddress
	parent := applicationAddress(address)
	actor := access.Actor{SubjectID: "user:observer", ClientID: "console"}
	keys, err := NewCursorKeys("cursor", map[string][]byte{"cursor": make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	draft := store.Environment{Address: address, Name: "preview", CreatedAt: now,
		Creator: &store.Creator{SubjectID: actor.SubjectID, SubjectKind: "user", ClientID: actor.ClientID}}
	draft.Address.EnvironmentID = "ien-00000000000000005"
	full := store.Environment{Address: address, Name: "full", CreatedAt: now, Confirmed: true}
	summary := store.Environment{Address: address, Name: "summary", CreatedAt: now, Confirmed: true}
	summary.Address.EnvironmentID = "ien-00000000000000002"
	hidden := store.Environment{Address: address, Name: "hidden", CreatedAt: now, Confirmed: true}
	hidden.Address.EnvironmentID = "ien-00000000000000003"
	withdrawn := store.Environment{Address: address, Name: "withdrawn", CreatedAt: now, Confirmed: true}
	withdrawn.Address.EnvironmentID = "ien-00000000000000004"
	for _, test := range []struct {
		name                                string
		service, denyParent, denyAllParents bool
		nameFilter                          *string
		summaryErr, registrationErr         error
		wantCode                            codes.Code
		wantIDs                             []string
	}{
		{name: "ordinary listing includes full and summary only", wantIDs: []string{full.Address.EnvironmentID, summary.Address.EnvironmentID}},
		{name: "service account retains full row only", service: true, wantIDs: []string{full.Address.EnvironmentID}},
		{name: "summary cannot bypass application list permission", denyParent: true, wantCode: codes.PermissionDenied},
		{name: "summary cannot reveal inaccessible application", denyAllParents: true, wantCode: codes.NotFound},
		{name: "summary permission error fails the whole page", summaryErr: access.ErrUnavailable, wantCode: codes.Unavailable},
		{name: "summary registration error fails the whole page", registrationErr: access.ErrUnavailable, wantCode: codes.Unavailable},
		{name: "explicit filter retains existing draft creator visibility", nameFilter: proto.String(`name="preview"`), wantIDs: []string{draft.Address.EnvironmentID}},
		{name: "explicit filter does not grant another principal the draft", nameFilter: proto.String(`name="preview"`), service: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			caller := actor
			if test.service {
				caller.SubjectID = "service_account:automation"
			}
			app := store.Application{Address: parent, Confirmed: true}
			catalogRepo := summaryCatalogRepository{app: app, scan: func(got store.Address, q store.CatalogQuery, visit func([]store.Environment) (bool, error)) error {
				if got != parent || q.Limit != store.CatalogCandidateLimit+1 || test.denyParent || test.denyAllParents {
					t.Fatalf("unexpected catalog scan %+v %+v", got, q)
				}
				rows := []store.Environment{full, summary, hidden, withdrawn, draft}
				if q.Name == "preview" {
					rows = []store.Environment{draft}
				}
				_, err := visit(rows)
				return err
			}}
			svc := Service{catalog: &catalog{repo: catalogRepo, cursors: keys},
				reservations: &reservations{repo: catalogRepo, authority: summaryCatalogAuthority{parent: parent}},
				authority: summaryTestAuthority{check: func(got access.Actor, object, relation string) (bool, error) {
					if got != caller {
						t.Errorf("authorization changed actor: %v", got)
					}
					if object == "iori_application:"+parent.ApplicationID {
						switch relation {
						case listEnvironments:
							return !test.denyParent && !test.denyAllParents, nil
						case readApplication:
							return !test.denyAllParents, nil
						case readDraft:
							return true, nil
						}
					}
					if object == "iori_environment:"+draft.Address.EnvironmentID || relation == readEnvironmentSummary && test.service {
						t.Errorf("unexpected summary-eligible principal or resource: %q %q", got.SubjectID, object)
					}
					switch relation {
					case readEnvironment:
						return object == "iori_environment:"+full.Address.EnvironmentID, nil
					case readEnvironmentSummary:
						if object == "iori_environment:"+summary.Address.EnvironmentID {
							return true, test.summaryErr
						}
						return object == "iori_environment:"+withdrawn.Address.EnvironmentID, nil
					default:
						t.Errorf("unexpected authorization check: %q %q", object, relation)
						return false, access.ErrUnavailable
					}
				}},
				registration: summaryTestRegistration(func(addr store.Address) (bool, error) {
					switch addr {
					case full.Address:
						return true, nil
					case summary.Address:
						return true, test.registrationErr
					case withdrawn.Address:
						return false, nil
					default:
						t.Errorf("unexpected registration check: %v", addr)
						return false, access.ErrUnavailable
					}
				}),
			}
			view, err := svc.List(WithAttempt(t.Context(), caller, "request", "", store.PublicAudience),
				&ioriv1.ListEnvironmentsRequest{ApplicationId: parent.ApplicationID, Filter: test.nameFilter})
			if status.Code(err) != test.wantCode || (err != nil) != (view == nil) {
				t.Fatalf("list returned %v, %v; want status %v", view, err, test.wantCode)
			}
			var ids []string
			for _, row := range view.GetEnvironments() {
				ids = append(ids, row.GetId())
			}
			if !slices.Equal(ids, test.wantIDs) || view.GetNextPageToken() != "" {
				t.Fatalf("wrong visible rows or pagination: %v; want IDs %v", view, test.wantIDs)
			}
		})
	}
}

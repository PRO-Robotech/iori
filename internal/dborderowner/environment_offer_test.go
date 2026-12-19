// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestEnvironmentOfferBeforeFirstAssignment(t *testing.T) {
	want := []string{"registered", "v_writespec", "v_requestdatabase", "wal", "provider", "registered", "v_writespec", "v_requestdatabase"}
	for _, tc := range []struct {
		name    string
		count   int
		allow   bool
		failure bool
	}{
		{"initial spec", len(want), true, false},
		{"not registered", 1, false, false},
		{"cannot order", 3, false, false},
		{"wrong declaration peer", 0, false, true},
		{"missing version", 0, false, true},
		{"wal unavailable", 4, false, true},
		{"provider absent", 5, false, false},
		{"provider error", 5, false, true},
		{"registration withdrawn", 6, false, false},
		{"permission withdrawn", 8, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy, q := registeredOfferFixture()
			q.RPC = ioriv1.EnvironmentService_ReplaceSpec_FullMethodName
			stamp := time.Unix(1700000000, 567000).UTC()
			q.EnvironmentVersion = stamp
			var events []string
			expiry := time.Now().UTC().Add(time.Second)
			c := EnvironmentOfferConfig{
				InstallationID: q.InstallationID, DeclarationPeers: policy.Peers,
				CheckSubject: func(ctx context.Context, subject, object, relation string) (bool, error) {
					events = append(events, relation)
					if subject != q.Actor.SubjectID || object != "iori_environment:"+q.Address.EnvironmentID {
						t.Fatal("checked the wrong principal or environment")
					}
					return !(tc.name == "cannot order" && relation == "v_requestdatabase" || tc.name == "permission withdrawn" && len(events) == 8), nil
				},
				Registered: func(ctx context.Context, address store.Address, at time.Time) (bool, error) {
					events = append(events, "registered")
					d, ok := ctx.Deadline()
					if address != q.Address || !at.Equal(stamp) || !ok || len(events) > 1 && d.After(expiry) {
						t.Fatal("wrong reservation, version or expiry")
					}
					return tc.name != "not registered" && !(tc.name == "registration withdrawn" && len(events) > 1), nil
				},
				Ready: func(context.Context) error {
					events = append(events, "wal")
					if tc.name == "wal unavailable" {
						return ErrUnavailable
					}
					return nil
				},
				Probe: func(_ context.Context, scope Scope, class string) (time.Time, error) {
					events = append(events, "provider")
					if scope != policy.Scope || class != q.Class {
						t.Fatal("wrong scope or class")
					}
					switch tc.name {
					case "provider absent":
						return time.Time{}, nil
					case "provider error":
						return time.Time{}, ErrUnavailable
					}
					return expiry, nil
				},
			}
			a, err := NewEnvironmentOffers(c)
			if err != nil {
				t.Fatal(err)
			}
			if tc.name == "missing version" {
				q.EnvironmentVersion = time.Time{}
			}
			if tc.name == "wrong declaration peer" {
				q.Peer.SPKISHA256[0] ^= 1
			}
			got, err := a.CheckDatabaseOffer(t.Context(), q)
			if !slices.Equal(events, want[:tc.count]) || tc.failure != errors.Is(err, ErrUnavailable) || (!tc.failure && err != nil) ||
				got.Available != tc.allow || (tc.allow && !got.ExpiresAt.Equal(expiry)) || (!tc.allow && got != (referencemeta.DatabaseOfferObservation{})) {
				t.Fatalf("offer=%+v err=%v checks=%v", got, err, events)
			}
		})
	}
}

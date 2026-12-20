// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
)

func TestOpenBaoDatabaseEnrollmentReportObserverRechecksAssignmentAndWAL(t *testing.T) {
	for _, mode := range []string{"confirmed", "assignment moved", "WAL changed", "initial authority denied", "expired readback"} {
		t.Run(mode, func(t *testing.T) {
			fixture := newDatabaseEnrollmentReportReadback(t)
			scope, generation := fixture.Receipt.Scope, fixture.Receipt.Generation
			var events []string
			confirm := func(ctx context.Context, asked dborderowner.Scope, gen string) (kindidentity.DatabaseEnrollmentConfirmation, error) {
				events = append(events, "confirm")
				if asked != scope || gen != generation {
					t.Fatal("assignment authority received a different selector")
				}
				fact := databaseEnrollmentReportTestFresh(fixture).Assignment
				if mode == "initial authority denied" {
					return fact, dborderowner.ErrDenied
				}
				if len(events) == 3 {
					switch mode {
					case "assignment moved":
						fact.AssignmentGeneration++
					case "WAL changed":
						fact.WALGeneration++
					}
				}
				return fact, nil
			}
			read := func(ctx context.Context, asked dborderowner.Scope, gen string) (kindidentity.BaoDatabaseEnrollmentVerifiedReadback, error) {
				events = append(events, "read")
				if asked != scope || gen != generation || ctx.Err() != nil {
					t.Fatal("native read lost its authorized scope")
				}
				until := time.Now().Add(500 * time.Millisecond)
				if mode == "expired readback" {
					until = time.Now()
				}
				return kindidentity.BaoDatabaseEnrollmentVerifiedReadback{Receipt: fixture.Receipt,
					OpenBaoServerSPKISHA256: fixture.OpenBaoServerSPKISHA256, IssuerSPKISHA256: fixture.IssuerSPKISHA256, ValidUntil: until}, nil
			}
			result, err := observeOpenBaoDatabaseEnrollment(t.Context(), scope, generation, confirm, read)
			if mode == "confirmed" {
				if err != nil || !reflect.DeepEqual(result.Receipt, fixture.Receipt) || result.IssuerSPKISHA256 != fixture.IssuerSPKISHA256 ||
					!reflect.DeepEqual(events, []string{"confirm", "read", "confirm"}) {
					t.Fatalf("native read was not bounded by current assignment and WAL: %v %v", events, err)
				}
			} else if err == nil || result.Receipt.Version != 0 || (mode == "initial authority denied" && len(events) != 1) {
				t.Fatalf("unconfirmed observation returned a receipt: %v %v", events, err)
			}
		})
	}
}

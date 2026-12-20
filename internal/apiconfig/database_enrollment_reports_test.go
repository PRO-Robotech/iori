// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestDatabaseEnrollmentReportsOnlyRemembersConfirmedReceipt(t *testing.T) {
	fixture := newDatabaseEnrollmentReportReadback(t)
	scope, generation := fixture.Receipt.Scope, fixture.Receipt.Generation
	var reads int
	service, err := NewDatabaseEnrollmentReports(scope.InstallationID,
		func(_ context.Context, asked dborderowner.Scope, gen string) (DatabaseEnrollmentReportReadback, error) {
			reads++
			if asked != scope || gen != generation {
				t.Fatal("observer received a different enrollment")
			}
			return databaseEnrollmentReportTestFresh(fixture), nil
		})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Read(t.Context(), scope, generation); !errors.Is(err, dborderowner.ErrUnavailable) || reads != 0 {
		t.Fatalf("unreported scope reached the observer: %v", err)
	}
	requireReport := func(t *testing.T, change func(*kindidentity.BaoDatabaseEnrollmentReportRequest)) error {
		t.Helper()
		request := databaseEnrollmentReportTestRequest(fixture)
		change(&request)
		_, err := service.Report(t.Context(), request, time.Now())
		return err
	}
	for name, change := range map[string]func(*kindidentity.BaoDatabaseEnrollmentReportRequest){
		"mount": func(r *kindidentity.BaoDatabaseEnrollmentReportRequest) { r.Receipt.BindingAccessor = "kv_different" },
		"issuer": func(r *kindidentity.BaoDatabaseEnrollmentReportRequest) {
			r.Receipt.IssuerSPKI = strings.Repeat("c", 64)
		},
		"serving key": func(r *kindidentity.BaoDatabaseEnrollmentReportRequest) { r.OpenBaoServerSPKISHA256[0] ^= 1 },
		"WAL":         func(r *kindidentity.BaoDatabaseEnrollmentReportRequest) { r.Assignment.WALGeneration++ },
		"stale":       func(r *kindidentity.BaoDatabaseEnrollmentReportRequest) { r.Assignment.ValidUntil = time.Now() },
	} {
		t.Run(name, func(t *testing.T) {
			if err := requireReport(t, change); err == nil {
				t.Fatal("unconfirmed evidence was accepted")
			}
			if _, err := service.Read(t.Context(), scope, generation); !errors.Is(err, dborderowner.ErrUnavailable) {
				t.Fatalf("unpinned receipt became readable: %v", err)
			}
		})
	}
	request, started := databaseEnrollmentReportTestRequest(fixture), time.Now()
	reply, err := service.Report(t.Context(), request, started)
	if err != nil || !reply.Valid(request, started, time.Now()) {
		t.Fatalf("valid report has no fresh acknowledgment: %v", err)
	}
	readback, err := service.Read(t.Context(), scope, generation)
	if err != nil || !reflect.DeepEqual(readback.Receipt, fixture.Receipt) || !readback.Assignment.ObservedAt.After(reply.Observation.Assignment.ObservedAt) {
		t.Fatalf("writer did not get a fresh OpenBao readback: %v", err)
	}

	fixture.Receipt.NamespaceID = "new-incarnation"
	if _, err := service.Read(t.Context(), scope, generation); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("writer accepted a different OpenBao incarnation: %v", err)
	}
	if _, err := service.Report(t.Context(), databaseEnrollmentReportTestRequest(fixture), time.Now()); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("different incarnation displaced a live pin for the same generation: %v", err)
	}
	fixture.Receipt.NamespaceID = "namespace-a"
	if _, err := service.Read(t.Context(), scope, generation); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("revoked pin returned without a new report: %v", err)
	}
	if _, err := service.Report(t.Context(), databaseEnrollmentReportTestRequest(fixture), time.Now()); err != nil {
		t.Fatalf("verified retry did not restore the current pin: %v", err)
	}
}

func TestDatabaseEnrollmentReportsExpiresWithoutAffectingFreshRecheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fixture := newDatabaseEnrollmentReportReadback(t)
		scope, generation := fixture.Receipt.Scope, fixture.Receipt.Generation
		calls := 0
		service, err := NewDatabaseEnrollmentReports(scope.InstallationID,
			func(context.Context, dborderowner.Scope, string) (DatabaseEnrollmentReportReadback, error) {
				calls++
				return databaseEnrollmentReportTestFresh(fixture), nil
			})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := service.Report(t.Context(), databaseEnrollmentReportTestRequest(fixture), time.Now()); err != nil {
			t.Fatal(err)
		}
		time.Sleep(databaseEnrollmentReportRetention)
		if _, err := service.Read(t.Context(), scope, generation); !errors.Is(err, dborderowner.ErrUnavailable) || calls != 1 {
			t.Fatalf("expired receipt reached the observer: calls=%d err=%v", calls, err)
		}
		if _, err := service.Report(t.Context(), databaseEnrollmentReportTestRequest(fixture), time.Now()); err != nil {
			t.Fatal(err)
		}
		fixture.Assignment.WALGeneration++
		if _, err := service.Read(t.Context(), scope, generation); !errors.Is(err, dborderowner.ErrDenied) {
			t.Fatalf("accepted a new WAL generation before its report: %v", err)
		}
		if _, err := service.Report(t.Context(), databaseEnrollmentReportTestRequest(fixture), time.Now()); err != nil {
			t.Fatal(err)
		}
		if _, err := service.Read(t.Context(), scope, generation); err != nil {
			t.Fatalf("fresh report did not confirm the new WAL generation: %v", err)
		}
	})
}

func newDatabaseEnrollmentReportReadback(t *testing.T) DatabaseEnrollmentReportReadback {
	t.Helper()
	scope := dborderowner.Scope{InstallationID: "installation-a", Address: store.Address{
		AccountID: "account-a", ProjectID: "project-a", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}}
	return databaseEnrollmentReportAt(t, scope, "8d78bbfb-2615-4845-a8cf-6adf471efa01")
}

func databaseEnrollmentReportAt(t *testing.T, scope dborderowner.Scope, generation string) DatabaseEnrollmentReportReadback {
	t.Helper()
	names, err := dbordereffect.DatabaseEnrollmentNames(scope, generation)
	if err != nil {
		t.Fatal(err)
	}
	var identities []kindidentity.DatabaseEnrollmentIdentity
	for _, suffix := range []string{"", "-auth", "-role", "-policy", "-lookup", "-binding"} {
		name := names.Provisioner + suffix
		pin := sha256.Sum256([]byte(name))
		identities = append(identities, kindidentity.DatabaseEnrollmentIdentity{Role: name, Policy: name, EntityID: name, SPKISHA256: hex.EncodeToString(pin[:])})
	}
	issuer := sha256.Sum256([]byte("fixture issuer"))
	return DatabaseEnrollmentReportReadback{Receipt: kindidentity.DatabaseEnrollmentReceipt{Version: 1, Scope: scope, Generation: generation,
		Namespace: names.Namespace, NamespaceID: "namespace-a", PrimaryMount: "iori-kv", PrimaryAccessor: "kv_primary",
		BindingMount: "iori-d5-kv", BindingAccessor: "kv_binding", AuthMount: "iori-d5-cert", AuthMountAccessor: "auth_cert_one",
		OrderPrefix: names.OrderPrefix, IssuerSPKI: hex.EncodeToString(issuer[:]), PlanSHA256: strings.Repeat("a", 64), Identities: identities},
		OpenBaoServerSPKISHA256: sha256.Sum256([]byte("fixture OpenBao endpoint")), IssuerSPKISHA256: issuer,
		Assignment: kindidentity.DatabaseEnrollmentConfirmation{Scope: scope, EnrollmentGeneration: generation,
			AssignmentID: "target", AssignmentGeneration: 1, AssignmentRevision: 2, WALGeneration: 3}}
}

func databaseEnrollmentReportTestFresh(fact DatabaseEnrollmentReportReadback) DatabaseEnrollmentReportReadback {
	fact.Assignment.ObservedAt = time.Now().UTC()
	fact.Assignment.ValidUntil = fact.Assignment.ObservedAt.Add(time.Second)
	return fact
}

func databaseEnrollmentReportTestRequest(fact DatabaseEnrollmentReportReadback) kindidentity.BaoDatabaseEnrollmentReportRequest {
	return kindidentity.BaoDatabaseEnrollmentReportRequest{Version: fact.Receipt.Version, Nonce: "8d78bbfb-2615-4845-a8cf-6adf471efa02", Receipt: fact.Receipt,
		OpenBaoServerSPKISHA256: fact.OpenBaoServerSPKISHA256, Assignment: databaseEnrollmentReportTestFresh(fact).Assignment}
}

func TestDatabaseEnrollmentReportsDoesNotRestoreStaleObservation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		old := newDatabaseEnrollmentReportReadback(t)
		fresh := old
		fresh.Assignment.WALGeneration++
		selected := old
		started, resume := make(chan struct{}), make(chan struct{})
		observations := 0
		service, err := NewDatabaseEnrollmentReports(old.Receipt.Scope.InstallationID,
			func(context.Context, dborderowner.Scope, string) (DatabaseEnrollmentReportReadback, error) {
				observations++
				value := databaseEnrollmentReportTestFresh(selected)
				if observations == 1 {
					close(started)
					<-resume
				}
				return value, nil
			})
		if err != nil {
			t.Fatal(err)
		}
		late := make(chan error, 1)
		go func() {
			_, err := service.Report(t.Context(), databaseEnrollmentReportTestRequest(old), time.Now())
			late <- err
		}()
		<-started
		time.Sleep(time.Millisecond)
		selected = fresh
		_, err = service.Report(t.Context(), databaseEnrollmentReportTestRequest(fresh), time.Now())
		close(resume)
		if err != nil {
			t.Fatal(err)
		}
		if err := <-late; !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("delayed observer restored stale state: %v", err)
		}
		got, err := service.Read(t.Context(), fresh.Receipt.Scope, fresh.Receipt.Generation)
		if err != nil || got.Assignment.WALGeneration != fresh.Assignment.WALGeneration {
			t.Fatalf("new WAL observation disappeared: %v", err)
		}
	})
}

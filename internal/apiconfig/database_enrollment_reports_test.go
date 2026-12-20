// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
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

func TestDatabaseEnrollmentReportsScopesV2AuditWitnessAndRevocation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		first := newDatabaseEnrollmentReportReadback(t)
		neighbor := first.Receipt.Scope
		neighbor.Address.EnvironmentID = "ien-00000000000000002"
		second := databaseEnrollmentReportAt(t, neighbor, "8d78bbfb-2615-4845-a8cf-6adf471efa06")
		for _, fact := range []*DatabaseEnrollmentReportReadback{&first, &second} {
			receipt := &fact.Receipt
			manifest, digest, err := kindidentity.DatabaseKubernetesEnrollmentManifest(receipt.Scope, receipt.Generation)
			if err != nil {
				t.Fatal(err)
			}
			receipt.Version, receipt.Kubernetes, receipt.PlanSHA256 = kindidentity.DatabaseEnrollmentKubernetesVersion, &manifest, digest
			receipt.AuthMount, receipt.AuthMountAccessor = kindidentity.FoundationAuthMount, "auth_kubernetes_one"
			receipt.IssuerSPKI, receipt.Identities, fact.IssuerSPKISHA256 = "", nil, [sha256.Size]byte{}
		}
		reads := 0
		service, err := newDatabaseEnrollmentReports(neighbor.InstallationID,
			func(_ context.Context, scope dborderowner.Scope, generation string) (DatabaseEnrollmentReportReadback, error) {
				reads++
				for _, fact := range []DatabaseEnrollmentReportReadback{first, second} {
					if fact.Receipt.Scope == scope && fact.Receipt.Generation == generation {
						return databaseEnrollmentReportTestFresh(fact), nil
					}
				}
				return DatabaseEnrollmentReportReadback{}, dborderowner.ErrDenied
			},
			kindidentity.DatabaseEnrollmentKubernetesVersion,
		)
		if err != nil {
			t.Fatal(err)
		}
		report := func(request kindidentity.BaoDatabaseEnrollmentReportRequest) error {
			_, err := service.Report(t.Context(), request, time.Now())
			return err
		}
		primary := databaseEnrollmentV2ReportTestRequest(t, first, "8d78bbfb-2615-4845-a8cf-6adf471efa07", true)
		foreign := databaseEnrollmentV2ReportTestRequest(t, second, "8d78bbfb-2615-4845-a8cf-6adf471efa08", true)
		for _, wrong := range []kindidentity.BaoDatabaseFoundationAuditWitness{{}, foreign.FoundationAudit} {
			tampered := primary
			tampered.FoundationAudit = wrong
			if err := report(tampered); !errors.Is(err, dborderowner.ErrInvalid) || reads != 0 {
				t.Fatalf("an unbound foundation witness reached the independent observer: %v", err)
			}
		}
		for _, request := range []kindidentity.BaoDatabaseEnrollmentReportRequest{primary, foreign, primary} {
			if err := report(request); err != nil {
				t.Fatalf("the authenticated V2 report did not converge: %v", err)
			}
		}
		confirm := func(request kindidentity.BaoDatabaseEnrollmentReportRequest, alter func(*dbordereffect.OpenBaoProviderEnrollmentQuery,
			*kindidentity.DatabaseEnrollmentConfirmation)) (kindidentity.BaoDatabaseFoundationAuditWitness, error) {
			r := request.Receipt
			query := dbordereffect.OpenBaoProviderEnrollmentQuery{Scope: r.Scope, Class: spec.DatabaseClassPostgresSmall, Generation: r.Generation,
				ServerSPKI: request.OpenBaoServerSPKISHA256, Audit: dbordereffect.OpenBaoAuditSource{DeviceID: "mvp",
					NamespaceID: r.NamespaceID, MountAccessor: r.BindingAccessor, Vault: vaultkv.Endpoint{Namespace: r.Namespace, KVMount: r.BindingMount}}}
			fact := databaseEnrollmentReportTestFresh(DatabaseEnrollmentReportReadback{Assignment: request.Assignment}).Assignment
			if alter != nil {
				alter(&query, &fact)
			}
			return service.ConfirmFoundationAudit(t.Context(), query, request.FoundationAudit.ReceiptSHA256, fact)
		}
		approved, err := confirm(primary, nil)
		if err != nil || approved != primary.FoundationAudit {
			t.Fatalf("replay or read changed the original audit deadline: %v", err)
		}
		if _, err := confirm(primary, func(q *dbordereffect.OpenBaoProviderEnrollmentQuery, _ *kindidentity.DatabaseEnrollmentConfirmation) {
			q.Audit.NamespaceID = "other"
		}); !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("a foreign namespace reused the audit lease: %v", err)
		}
		if _, err := confirm(primary, func(_ *dbordereffect.OpenBaoProviderEnrollmentQuery, f *kindidentity.DatabaseEnrollmentConfirmation) {
			f.WALGeneration++
		}); !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("a changed WAL reused the audit lease: %v", err)
		}

		time.Sleep(time.Millisecond)
		unavailable := databaseEnrollmentV2ReportTestRequest(t, first, "8d78bbfb-2615-4845-a8cf-6adf471efa09", false)
		if err := report(unavailable); !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("an unavailable auditor received a positive response: %v", err)
		}
		if err := report(primary); !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("an older report republished a revoked witness: %v", err)
		}
		if _, err := confirm(primary, nil); !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("the provider retained a revoked witness: %v", err)
		}
		if _, err := confirm(foreign, nil); err != nil {
			t.Fatalf("a revocation affected a neighboring provider: %v", err)
		}

		time.Sleep(time.Millisecond)
		recovered := databaseEnrollmentV2ReportTestRequest(t, first, "8d78bbfb-2615-4845-a8cf-6adf471efa10", true)
		if err := report(recovered); err != nil {
			t.Fatalf("a fresh audit did not restore its exact provider: %v", err)
		}
		if err := report(unavailable); !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("an old unavailable observation received a positive response: %v", err)
		}
		if _, err := confirm(recovered, nil); err != nil {
			t.Fatalf("an older revocation removed a fresh lease: %v", err)
		}
		time.Sleep(recovered.FoundationAudit.ValidUntil().Sub(time.Now()))
		if _, err := confirm(recovered, nil); !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("an unrenewed lease survived expiration: %v", err)
		}
		if _, err := service.Read(t.Context(), recovered.Receipt.Scope, recovered.Receipt.Generation); !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("the writer could read with an expired audit lease: %v", err)
		}
	})
}

func TestSubmittedDatabaseEnrollmentNeedsIndependentLiveReadAfterRestart(t *testing.T) {
	fact := newDatabaseEnrollmentReportReadback(t)
	receipt := &fact.Receipt
	manifest, digest, err := kindidentity.DatabaseKubernetesEnrollmentManifest(receipt.Scope, receipt.Generation)
	if err != nil {
		t.Fatal(err)
	}
	receipt.Version, receipt.Kubernetes, receipt.PlanSHA256 = kindidentity.DatabaseEnrollmentKubernetesVersion, &manifest, digest
	receipt.AuthMount, receipt.AuthMountAccessor = kindidentity.FoundationAuthMount, "auth_kubernetes_one"
	receipt.IssuerSPKI, receipt.Identities, fact.IssuerSPKISHA256 = "", nil, [sha256.Size]byte{}
	request := databaseEnrollmentV2ReportTestRequest(t, fact, "8d78bbfb-2615-4845-a8cf-6adf471efa12", true)
	persisted := request.FoundationAudit
	scope, generation := receipt.Scope, receipt.Generation
	var providerUnavailable, revokeDuringRead, changedReceipt bool
	observations := 0
	makeReader := func() *DatabaseEnrollmentReports {
		t.Helper()
		api, err := newDatabaseEnrollmentReports(scope.InstallationID,
			func(_ context.Context, _ dborderowner.Scope, _ string) (DatabaseEnrollmentReportReadback, error) {
				observations++
				if providerUnavailable {
					return DatabaseEnrollmentReportReadback{}, dborderowner.ErrUnavailable
				}
				if revokeDuringRead {
					persisted = kindidentity.BaoDatabaseFoundationAuditWitness{}
				}
				current := databaseEnrollmentReportTestFresh(fact)
				if changedReceipt {
					current.Receipt.NamespaceID = "different-incarnation"
				}
				return current, nil
			}, kindidentity.DatabaseEnrollmentKubernetesVersion)
		if err != nil {
			t.Fatal(err)
		}
		api.readWitness = func(_ context.Context, requested dborderowner.Scope, uuid string) (kindidentity.BaoDatabaseFoundationAuditWitness, error) {
			if requested != scope || uuid != generation {
				return kindidentity.BaoDatabaseFoundationAuditWitness{}, dborderowner.ErrDenied
			}
			return persisted, nil
		}
		return api
	}
	if live, err := makeReader().Read(t.Context(), scope, generation); err != nil || live.Receipt.NamespaceID != receipt.NamespaceID || observations != 1 {
		t.Fatalf("pending witness did not independently verify the current provider: %v", err)
	}
	providerUnavailable = true
	if _, err := makeReader().Read(t.Context(), scope, generation); !errors.Is(err, dborderowner.ErrUnavailable) || observations != 2 {
		t.Fatalf("restart reused a verification while the provider was unavailable: %v", err)
	}
	providerUnavailable = false
	changedReceipt = true
	if _, err := makeReader().Read(t.Context(), scope, generation); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("accepted a different OpenBao incarnation: %v", err)
	}
	changedReceipt = false
	revokeDuringRead = true
	if _, err := makeReader().Read(t.Context(), scope, generation); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("a revocation racing live verification was lost: %v", err)
	}
	if _, err := makeReader().Read(t.Context(), scope, generation); !errors.Is(err, dborderowner.ErrUnavailable) || observations != 4 {
		t.Fatalf("revoked witness reached the provider after restart: %v", err)
	}
}

func databaseEnrollmentV2ReportTestRequest(t *testing.T, fact DatabaseEnrollmentReportReadback, nonce string,
	available bool,
) kindidentity.BaoDatabaseEnrollmentReportRequest {
	t.Helper()
	request := databaseEnrollmentReportTestRequest(fact)
	request.Version, request.Nonce = kindidentity.DatabaseEnrollmentKubernetesVersion, nonce
	digest, err := kindidentity.DatabaseEnrollmentReceiptSHA256(request.Receipt)
	if err != nil {
		t.Fatal(err)
	}
	assignment, err := json.Marshal(databaseEnrollmentReportAuthorization(request.Assignment))
	if err != nil {
		t.Fatal(err)
	}
	r := request.Receipt
	request.FoundationAudit = kindidentity.BaoDatabaseFoundationAuditWitness{
		ReportNonce: nonce, DeviceID: "mvp", ReceiptSHA256: digest, OpenBaoServerSPKISHA256: request.OpenBaoServerSPKISHA256,
		Namespace: r.Namespace, NamespaceID: r.NamespaceID, BindingMount: r.BindingMount, BindingAccessor: r.BindingAccessor,
		AssignmentSHA256: sha256.Sum256(append([]byte("iori/database/openbao/foundation-audit-assignment/v2\x00"), assignment...)),
		ObservedAt:       time.Now().UTC(),
		Available:        available,
	}
	return request
}

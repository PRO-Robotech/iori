//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/assignmentcontroller"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/nativeadmission"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

const databaseInstallationFixtureNamespaceUID = "afeea304-a7d9-4156-9186-fc31121e0c95"

func TestAssignmentDatabaseDirectoryStartsBeforeTheFirstWriter(t *testing.T) {
	f := newManagedHTTPSRuntimeFixture(t)
	w := f.workload
	if server, err := w.openAssignmentDatabaseDirectory(t.Context(), f.config, nil, nil); err != nil || server != nil {
		t.Fatalf("unconfigured directory opened: %v", err)
	}
	w.config.DatabaseOrderRegistry = &assignmentDatabaseOrderRegistry{InfraNamespaceUID: databaseInstallationFixtureNamespaceUID}
	w.databaseEnrollments = &databaseEnrollmentDirectory{}
	admission, err := w.openNativeWorkloadAdmission(f.config, nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := protectedFixtureDir(t)
	kube := databaseOrderGuardWriter(t, dir)
	w.embedded.effect.Kubernetes = effectKubernetes{Origin: w.identity.Origin, CAFile: kube.CAFile}
	w.embedded.effect.Database = Database{DSNFile: filepath.Join(dir, "controller.dsn"), CAFile: kube.CAFile}
	w.embedded.wal = &walauthority.Client{}
	leaseKey, _ := databaseOrderGuardKey(t)
	caPin := sha256.Sum256([]byte("webhook CA"))
	guardPath := writeFile(t, dir, "guard.json", directoryWireJSON(t, map[string]any{
		"version": 1, "apiServerUid": "00000000-0000-4000-8000-000000000003", "validatingWebhookConfiguration": "iori-cnpg-create",
		"timeout": "1s", "vwcReadTokenFile": filepath.Join(dir, "vwc-reader.token"), "leaseFile": filepath.Join(dir, "guard.lease"),
		"leasePublicKey": base64.RawURLEncoding.EncodeToString(leaseKey),
		"endpoint": nativeCNPGGuardEndpoint{
			ServiceNamespace: "prt-iori", ServiceName: "admission", ServicePort: 443, CABundleSHA256: hex.EncodeToString(caPin[:]),
		},
	}), 0600)
	cfg := f.config
	cfg.Timeout = Duration(time.Second)
	var configured *http.Server
	_, transport, _, _ := directoryWireTLS(t, func(provider NativeDatabaseProviderRuntime) http.Handler {
		cfg.DatabaseOrderDirectory = &assignmentDatabaseOrderDirectory{
			Listen: provider.Listen, PeerURI: provider.PeerURI, PeerSPKISHA256: hex.EncodeToString(provider.PeerSPKI[:]),
			GuardConfigFile: guardPath, CNPGWebhookName: "create.iori.example", KubernetesSPKISHA256: hex.EncodeToString(kube.ServerSPKISHA256[:]),
		}
		checks := &databaseInstallationChecks{
			registry: func(context.Context) error {
				t.Error("profile request checked the database registrar")
				return dborderowner.ErrUnavailable
			},
			bao: func(context.Context) (time.Time, error) {
				t.Error("profile request ran an offer check")
				return time.Time{}, dborderowner.ErrUnavailable
			},
		}
		configured, err = w.openAssignmentDatabaseDirectory(t.Context(), cfg, checks, admission)
		if err != nil {
			t.Fatal(err)
		}
		return configured.Handler
	})
	if configured.TLSConfig.ClientAuth != tls.RequireAndVerifyClientCert || configured.TLSConfig.MinVersion != tls.VersionTLS13 ||
		configured.Addr == admission.Addr || w.databaseWriterSessions == nil {
		t.Fatal("database directory lacks its separate authenticated listener or writer lookup")
	}
	source := newNativeProviderSourceFixture(t)
	read, err := newDatabaseProviderProfileClient(cfg.InstallationID, transport)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := read(t.Context(), source.selection); !errors.Is(err, dborderowner.ErrNotFound) {
		t.Fatalf("profile without a writer returned %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, databaseProviderProfilePath, nil)
	res := httptest.NewRecorder()
	admission.Handler.ServeHTTP(res, req)
	if res.Code != http.StatusNotFound {
		t.Fatalf("database profile exposed on admission: %d", res.Code)
	}
	if w.databaseWriterSessions.enrollments != w.databaseEnrollments || w.databaseEnrollments.reports != nil {
		t.Fatal("unconfigured directory opened an enrollment report observer")
	}

	cfg.Iori.FederatedCredential = &assignmentControllerFederation{Kubernetes: controllerTokenRequest{
		Issuer: installationFixtureIssuer, ServiceAccount: w.tokenScope.serviceAccount, TokenFile: databaseControllerMount + "token",
	}}
	w.tokenScope.audience = installationFixtureIssuer
	w.embedded.local.preparation.material.Vault.Origin = databaseOpenBaoOrigin
	cfg.Iori.Connection.TLS = MTLS{CertificateFile: filepath.Join(dir, "controller.crt"), KeyFile: filepath.Join(dir, "controller.key")}
	checks, err := w.databaseInstallation(cfg)
	if err != nil {
		t.Fatal(err)
	}
	profile := cfg.DatabaseOrderDirectory
	profile.EnrollmentReport = &assignmentDatabaseEnrollmentReport{OpenBaoProfileFile: databaseEnrollmentReportProfileFile}
	if _, _, err := profile.pins(); err == nil {
		t.Fatal("enabled reports without a publication peer")
	}
	publicationPin := sha256.Sum256([]byte("publication peer"))
	profile.PublicationPeer = &AssignmentDatabasePublicationPeer{
		PeerURI: "spiffe://provider.example/publication", PeerSPKISHA256: hex.EncodeToString(publicationPin[:]), UseActiveAssignment: true,
	}
	profile.EnrollmentReport.OpenBaoProfileFile = filepath.Join(dir, "untrusted-profile.json")
	if _, _, err := profile.pins(); err == nil {
		t.Fatal("accepted a path outside the installed projection")
	}
	profile.EnrollmentReport.OpenBaoProfileFile = databaseEnrollmentReportProfileFile
	profile.EnrollmentReport.EnrollmentVersion = 2
	if _, _, err := profile.pins(); err != nil {
		t.Fatal(err)
	}
	profile.PublicationPeer.UseActiveAssignment = false
	if _, _, err := profile.pins(); err == nil {
		t.Fatal("accepted static Kubernetes report selector")
	}
	profile.PublicationPeer.UseActiveAssignment = true
	profile.EnrollmentReport.EnrollmentVersion = 3
	if _, _, err := profile.pins(); err == nil {
		t.Fatal("accepted unknown enrollment version")
	}
	profile.EnrollmentReport.EnrollmentVersion = 1
	if server, err := w.openAssignmentDatabaseDirectory(t.Context(), cfg, checks, admission); err != nil || server == nil ||
		w.databaseWriterSessions.enrollments != w.databaseEnrollments || w.databaseEnrollments.reports == nil {
		t.Fatalf("assignment controller failed to initialize report verification before material exists: %v", err)
	}
}

func TestAssignmentDatabaseDirectoryBindsScopedWriterProbe(t *testing.T) {
	f := newAssignmentDatabaseOwnerFixture(t)
	w, cfg := f.workload, f.cfg
	pin := sha256.Sum256([]byte("kubernetes API"))
	cfg.DatabaseOrderDirectory = &assignmentDatabaseOrderDirectory{
		Listen:  ControllerListener{Address: ":9444", CertificateFile: "/tls/directory.crt", KeyFile: "/tls/directory.key", ClientCAFile: "/tls/metadata-ca.crt"},
		PeerURI: "spiffe://owner.example/metadata", PeerSPKISHA256: hex.EncodeToString(pin[:]),
		GuardConfigFile: "/etc/iori/cnpg-guard.json", CNPGWebhookName: "create.iori.example", KubernetesSPKISHA256: hex.EncodeToString(pin[:]),
	}
	var err error
	w.databaseWriterSessions, err = newActiveDatabaseWriterSessions(cfg.InstallationID)
	if err != nil {
		t.Fatal(err)
	}
	runtime := f.session.Runtime
	if err := w.bindDatabaseDirectoryWriter(cfg, &runtime); !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatalf("unobserved writer was accepted: %v", err)
	}
	runtime.ProviderProbe = &dborderbridge.NativeDatabaseProviderProbeConfig{}
	runtime.Owner.CNPG.Writer.ServerSPKISHA256 = pin
	runtime.Owner.CNPG.Observer.WebhookName = cfg.DatabaseOrderDirectory.CNPGWebhookName
	runtime.GuardConfigFile = "/etc/iori/other-guard.json"
	if err := w.bindDatabaseDirectoryWriter(cfg, &runtime); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("another CNPG guard was accepted: %v", err)
	}
	runtime.GuardConfigFile = ""
	if err := w.bindDatabaseDirectoryWriter(cfg, &runtime); err != nil || runtime.ProviderProbe != nil ||
		runtime.activeWriter == nil || runtime.activeWriter.sessions != w.databaseWriterSessions ||
		runtime.GuardConfigFile != cfg.DatabaseOrderDirectory.GuardConfigFile {
		t.Fatalf("writer did not receive the installation's guard and lookup slot: %v", err)
	}
	if _, err := w.databaseWriterSessions.resolve(t.Context(), f.scope); !errors.Is(err, dborderowner.ErrNotFound) {
		t.Fatalf("preparing a writer exposed the unactivated profile: %v", err)
	}
}

func TestDatabaseInstallationAdmissionMountsWithLiveNamespaceAndWriter(t *testing.T) {
	f := newManagedHTTPSRuntimeFixture(t)
	if f.workload.config.DatabaseOrderRegistry != nil {
		t.Fatal("unexpected default profile")
	}
	server, err := f.workload.openNativeWorkloadAdmission(f.config, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := managedHTTPSFixtureReview(t, server, dbordereffect.AdmissionPath, []byte("{}")).Code; got != http.StatusNotFound {
		t.Fatalf("CNPG handler exposed on an unenrolled controller: %d", got)
	}
	f = newManagedHTTPSRuntimeFixture(t)
	f.workload.config.DatabaseOrderRegistry = &assignmentDatabaseOrderRegistry{InfraNamespaceUID: databaseInstallationFixtureNamespaceUID, RequiredPlatforms: []string{"linux/amd64"}}
	server, err = f.workload.openNativeWorkloadAdmission(f.config, nil)
	if err != nil {
		t.Fatal(err)
	}
	if server.TLSConfig.ClientAuth != tls.NoClientCert || server.TLSConfig.ClientCAs != nil || f.workload.databaseAdmission == nil {
		t.Fatal("CNPG lacks a server-only admission listener")
	}
	for _, path := range []string{dbordereffect.AdmissionPath, nativeadmission.NativeCreatePath, nativeadmission.ManagedHTTPSCreatePath} {
		if got := managedHTTPSFixtureReview(t, server, path, []byte("{}")).Code; got != http.StatusBadRequest {
			t.Fatalf("malformed %s review returned %d", path, got)
		}
	}
}

func TestDatabaseInstallationAdmissionRejectsReplacedActorsAndNamespace(t *testing.T) {
	for _, change := range []string{"missing uid", "changed namespace", "replaced writer", "other pod", "other Pod uid", "other SA"} {
		t.Run(change, func(t *testing.T) {
			f := newManagedHTTPSRuntimeFixture(t)
			w := f.workload
			w.config.DatabaseOrderRegistry = &assignmentDatabaseOrderRegistry{InfraNamespaceUID: databaseInstallationFixtureNamespaceUID, RequiredPlatforms: []string{"linux/amd64"}}
			switch change {
			case "missing uid":
				w.config.DatabaseOrderRegistry.InfraNamespaceUID = ""
			case "changed namespace":
				w.config.DatabaseOrderRegistry.InfraNamespaceUID = managedHTTPSFixtureNS
			case "replaced writer":
				jwt := installationAPITokenFixture(t, func(claims map[string]any) {
					claims["kubernetes.io"].(map[string]any)["serviceaccount"].(map[string]string)["uid"] = managedHTTPSFixtureNS
				})
				w.effectCredential = func(context.Context) (string, error) { return jwt, nil }
			case "other pod":
				w.tokenScope.podName = "different"
			case "other Pod uid":
				w.tokenScope.podUID = managedHTTPSFixtureNS
			case "other SA":
				w.tokenScope.serviceAccount = "iori-proxy"
			}
			if server, err := w.openNativeWorkloadAdmission(f.config, nil); err == nil || server != nil || w.databaseAdmission != nil {
				t.Fatal("opened a webhook with changed lifetime")
			}
		})
	}
}

func TestDatabaseOfferProjectionUsesBoundControllerAndIndependentToken(t *testing.T) {
	scope := installationKubernetesTokenScope{namespace: "prt-iori", serviceAccount: "iori-controller", podName: "iori-controller-1", podUID: installationFixturePodUID, issuer: installationFixtureIssuer, audience: installationFixtureIssuer}
	kube := controllerTokenRequest{ServiceAccount: scope.serviceAccount, Issuer: scope.issuer, TokenFile: databaseControllerMount + "token"}
	got, err := databaseOfferProjection(scope, kube, databaseOpenBaoOrigin)
	if err != nil || got.OpenBaoOrigin != databaseOpenBaoOrigin || got.PodName != scope.podName || got.PodUID != scope.podUID ||
		got.OpenBaoCAFile != databaseControllerMount+"openbao-root.crt" || got.KubernetesTokenFile != kube.TokenFile || got.OfferTokenFile != databaseControllerMount+"database-offer-token" {
		t.Fatalf("invalid projection: %v", err)
	}
	for _, change := range []string{"namespace", "role", "token", "origin", "audience"} {
		s, k, origin := scope, kube, databaseOpenBaoOrigin
		switch change {
		case "namespace":
			s.namespace = "prt-openbao"
		case "role":
			s.serviceAccount = "iori-proxy"
			k.ServiceAccount = s.serviceAccount
		case "token":
			k.TokenFile = got.OfferTokenFile
		case "origin":
			origin = "https://example.test"
		case "audience":
			s.audience = "other"
		}
		if _, err := databaseOfferProjection(s, k, origin); err == nil {
			t.Fatalf("accepted %s drift", change)
		}
	}
}

func TestAssignmentDatabaseOfferLoadsDedicatedDirectoryCredential(t *testing.T) {
	authority := newDatabaseReferenceTestAuthority(t)
	dedicated := authority.credential(t, "iori_database_qualification_directory", 61, "")
	proxy := authority.credential(t, "iori_proxy", 62, "")
	const login = "iori_db_order_scope_directory"
	for _, test := range []struct {
		name       string
		user       string
		sslMode    string
		credential databaseReferenceCertificate
		allowed    bool
	}{
		{"installed controller profile", login, "verify-full", dedicated, true},
		{"proxy certificate", login, "verify-full", proxy, false},
		{"registrar login", "iori_db_order_scope_registrar", "verify-full", dedicated, false},
		{"password authentication", login + ":fixture-password", "verify-full", dedicated, false},
		{"server name verification missing", login, "verify-ca", dedicated, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			dsn := fmt.Sprintf("postgresql://%s@postgresql.fixture/iori?sslmode=%s&sslcert=%s&sslkey=%s",
				test.user, test.sslMode, test.credential.CertificateFile, test.credential.KeyFile)
			db := Database{DSNFile: writeFile(t, protectedFixtureDir(t), "directory.dsn", []byte(dsn), 0600), CAFile: authority.ca}
			got, err := loadDatabaseOfferDirectory(db)
			if !test.allowed {
				if got != nil || !errors.Is(err, dborderowner.ErrUnavailable) {
					t.Fatalf("unavailable directory credentials produced a SQL config: %v", err)
				}
				return
			}
			if err != nil || got.ConnConfig.User != login || got.MaxConns != 1 || got.MinConns != 0 || got.MinIdleConns != 0 {
				t.Fatalf("installed profile did not produce a bounded directory connection: %v", err)
			}
		})
	}
}

func TestAssignmentDatabaseOfferRequiresFreshDirectoryObservation(t *testing.T) {
	available := func(context.Context) (time.Time, error) { return time.Now().Add(time.Minute), nil }
	checks := databaseInstallationChecks{registry: func(context.Context) error { return nil }, bao: available}
	var offer databaseOfferReadiness
	observe := offer.checkComponents(checks.checkOfferRegistry, available, checks.bao)
	scope := directoryWireSelection().Scope
	request := directoryWireJSON(t, databaseProviderProbeRequest{Version: 1, RequestID: "00000000-0000-4000-8000-000000000004",
		Scope: scope, Class: spec.DatabaseClassPostgresSmall})
	assertOffer := func(wantStatus int) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), dborderowner.DatabaseProviderProbeLifetime)
		defer cancel()
		reply, status := readDatabaseProviderDirectoryProbe(ctx, request, scope.InstallationID,
			func(ctx context.Context, _ dborderowner.Scope, _ string) (time.Time, error) { return offer.read(ctx) })
		if status != wantStatus || reply.ValidUntil.IsZero() != (wantStatus != http.StatusOK) {
			t.Fatalf("offer validity %v with response %d, want %d", reply.ValidUntil, status, wantStatus)
		}
	}

	// A caller-supplied writer can use the directory listener without the
	// native profile, but it cannot publish an installation offer.
	offer.refresh(t.Context(), observe)
	assertOffer(http.StatusServiceUnavailable)

	var calls int
	var directoryErr error
	checks.directory = func(ctx context.Context) error {
		calls++
		if _, ok := ctx.Deadline(); !ok {
			t.Error("directory check has no deadline")
		}
		return directoryErr
	}
	if err := checks.confirm(t.Context()); err != nil || calls != 0 {
		t.Fatalf("startup checks used the offer's directory probe: %d %v", calls, err)
	}
	offer.refresh(t.Context(), observe)
	assertOffer(http.StatusOK)
	directoryErr = dborderowner.ErrUnavailable
	offer.refresh(t.Context(), observe)
	assertOffer(http.StatusServiceUnavailable)
	directoryErr = nil
	offer.refresh(t.Context(), observe)
	assertOffer(http.StatusOK)
	if calls != 3 {
		t.Fatalf("got %d directory checks for three offers", calls)
	}
}

func TestDatabaseInstallationGateDoesNotCacheFailedProbesOrBlockDiscovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	var calls atomic.Int32
	first := make(chan struct{})
	probes := databaseInstallationChecks{
		registry: func(ctx context.Context) error {
			if _, ok := ctx.Deadline(); !ok {
				t.Error("registry without a deadline")
			}
			return nil
		},
		bao: func(ctx context.Context) (time.Time, error) {
			switch calls.Add(1) {
			case 1:
				select {
				case <-first:
				case <-ctx.Done():
					return time.Time{}, ctx.Err()
				}
				return time.Time{}, errors.New("private upstream detail")
			case 2:
				return time.Now().Add(-time.Second), nil
			default:
				return time.Now().Add(time.Second), nil
			}
		},
	}
	seen := make(chan error, 10)
	discoveryFailed := errors.New("discovery failure")
	run := func(ctx context.Context, _ func(assignmentcontroller.Event), observe func(error)) error {
		observe(nil)
		if err := <-seen; !errors.Is(err, errDatabaseInstallationPending) {
			t.Fatalf("premature readiness: %v", err)
		}
		observe(discoveryFailed)
		if err := <-seen; !errors.Is(err, discoveryFailed) {
			t.Fatalf("lost discovery failure: %v", err)
		}
		close(first)
		for calls.Load() < 3 && ctx.Err() == nil {
			time.Sleep(time.Millisecond)
		}
		select {
		case <-seen:
			t.Fatal("successful check erased a later discovery failure")
		default:
		}
		for ctx.Err() == nil {
			observe(nil)
			if err := <-seen; err == nil {
				break
			} else if !errors.Is(err, errDatabaseInstallationPending) {
				t.Fatal(err)
			}
		}
		if calls.Load() != 3 || ctx.Err() != nil {
			t.Fatalf("startup retry count %d: %v", calls.Load(), ctx.Err())
		}
		observe(discoveryFailed)
		// A completed probe can notify us between the poll and its read.
		// The final notification must still be the newer discovery failure.
		var last error
		for len(seen) > 0 {
			last = <-seen
		}
		if !errors.Is(last, discoveryFailed) {
			t.Fatalf("discovery incorrectly latched: %v", last)
		}
		return nil
	}
	if err := probes.gate(run, 5*time.Millisecond)(ctx, nil, func(err error) { seen <- err }); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 3 {
		t.Fatalf("unexpected background checks after success: %d", calls.Load())
	}
}

func TestDatabaseInstallationReadyWhenChecksFinishAfterDiscovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	start := make(chan struct{})
	seen := make(chan error, 3)
	checks := databaseInstallationChecks{
		registry: func(ctx context.Context) error {
			select {
			case <-start:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
		bao: func(context.Context) (time.Time, error) { return time.Now().Add(2 * time.Second), nil },
	}
	run := func(ctx context.Context, _ func(assignmentcontroller.Event), observe func(error)) error {
		observe(nil)
		if err := <-seen; err != errDatabaseInstallationPending {
			t.Fatalf("got %v before SQL could complete", err)
		}
		close(start)
		select {
		case err := <-seen:
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if err := checks.gate(run, time.Second)(ctx, nil, func(err error) { seen <- err }); err != nil {
		t.Fatal(err)
	}
}

func TestDatabaseInstallationStopsOutstandingChecksOnShutdown(t *testing.T) {
	start, stop := make(chan struct{}), make(chan struct{})
	checks := databaseInstallationChecks{
		registry: func(ctx context.Context) error { close(start); <-ctx.Done(); close(stop); return ctx.Err() },
		bao:      func(context.Context) (time.Time, error) { return time.Now().Add(time.Second), nil },
	}
	stopRun := errors.New("scheduler stopped")
	run := func(ctx context.Context, _ func(assignmentcontroller.Event), observe func(error)) error {
		select {
		case <-start:
			return stopRun
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if err := checks.gate(run, time.Second)(t.Context(), nil, func(error) { t.Error("unexpected readiness") }); !errors.Is(err, stopRun) {
		t.Fatal(err)
	}
	select {
	case <-stop:
	default:
		t.Fatal("run returned before the registry client stopped")
	}
}

func TestDatabaseInstallationRunsOfferObserverWithoutPodReadiness(t *testing.T) {
	started, stopped := make(chan struct{}), make(chan struct{})
	checks := databaseInstallationChecks{reconcileOffer: func(ctx context.Context) {
		close(started)
		<-ctx.Done()
		close(stopped)
	}}
	run := func(ctx context.Context, _ func(assignmentcontroller.Event), observe func(error)) error {
		if observe != nil {
			t.Fatal("unexpected Pod readiness callback")
		}
		select {
		case <-started:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := checks.gate(run, time.Second)(ctx, nil, nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-stopped:
	default:
		t.Fatal("controller exited before the offer observer")
	}
}

func TestDatabaseInstallationRejectsSecondRunUntilOfferObserverStops(t *testing.T) {
	started, stopping, finish := make(chan struct{}), make(chan struct{}), make(chan struct{})
	finishChecks := sync.OnceFunc(func() { close(finish) })
	defer finishChecks()
	var offerRuns atomic.Int32
	checks := databaseInstallationChecks{reconcileOffer: func(ctx context.Context) {
		if offerRuns.Add(1) == 1 {
			close(started)
			<-ctx.Done()
			close(stopping)
			<-finish
		}
	}}
	owner, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	run := checks.gate(func(ctx context.Context, _ func(assignmentcontroller.Event), _ func(error)) error {
		if ctx != owner {
			t.Error("duplicate run reached the scheduler")
			return nil
		}
		<-ctx.Done()
		return ctx.Err()
	}, time.Second)
	done := make(chan error, 1)
	go func() { done <- run(owner, nil, nil) }()
	select {
	case <-started:
	case <-owner.Done():
		t.Fatal("offer observer did not start")
	}
	assertRejected := func() {
		t.Helper()
		if err := run(t.Context(), nil, nil); !errors.Is(err, errDatabaseInstallationRunning) || offerRuns.Load() != 1 {
			t.Fatalf("duplicate run started an offer observer: %d runs, %v", offerRuns.Load(), err)
		}
	}
	assertRejected()
	cancel()
	<-stopping
	assertRejected()
	select {
	case <-done:
		t.Fatal("the first run returned before the offer observer stopped")
	default:
	}
	finishChecks()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("controller stopped with %v", err)
	}
	if err := run(owner, nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("controller retained ownership after the offer observer stopped: %v", err)
	}
}

func TestDatabaseInstallationFailuresDoNotExposeUpstreamErrors(t *testing.T) {
	private := errors.New("sensitive upstream response")
	checks := databaseInstallationChecks{registry: func(context.Context) error { return private }, bao: func(context.Context) (time.Time, error) { return time.Now().Add(time.Second), nil }}
	if err := checks.confirm(t.Context()); err != errDatabaseInstallationRegistry {
		t.Fatalf("exposed registrar error: %v", err)
	}
	checks.registry = func(context.Context) error { return nil }
	checks.bao = func(context.Context) (time.Time, error) { return time.Time{}, private }
	if err := checks.confirm(t.Context()); err != errDatabaseInstallationBao {
		t.Fatalf("exposed OpenBao error: %v", err)
	}
}

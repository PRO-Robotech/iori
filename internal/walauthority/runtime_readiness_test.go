// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/store"
)

func runtimeReadinessPacket(a Admission, contract store.DatabaseContract, login string) wireRequest {
	packet := testReadinessPacket(a, "B/10", 0)
	packet.Phase = contractReadinessPhase
	packet.wireContract = wireContract{Contract: contract, DatabaseOID: "16401", LoginOID: login}
	return packet
}

type runtimeReadinessObserver struct {
	streamObserverFunc
	grants func(time.Time) DatabaseGrants
}

func (o runtimeReadinessObserver) observeReadinessStreams(ctx context.Context, admission Admission) ([]StreamObservation, error) {
	observations, err := o.ObserveStreams(ctx, admission)
	if err == nil && len(observations) == 1 {
		observations[0].Grants = o.grants(observations[0].ObservedAt)
	}
	return observations, err
}

func TestRuntimeWALReadinessUsesPublishedGrant(t *testing.T) {
	for _, mode := range []string{"production", "kind local", "kind remote"} {
		t.Run(mode, func(t *testing.T) {
			a := testAdmission()
			config := testOwnerConfig()
			if mode != "production" {
				config.Profile = ProfileKindSingleNode
				a = kindAddressRefreshTestAdmission()
			}
			var reads, samples int
			reader := admissionReaderFunc(func(context.Context, string) (Admission, error) {
				reads++
				return a, nil
			})
			var grantAt time.Time
			observer := runtimeReadinessObserver{
				streamObserverFunc: func(ctx context.Context, a Admission) ([]StreamObservation, error) {
					samples++
					return stableTestStream(ctx, a)
				},
				grants: func(observedAt time.Time) DatabaseGrants {
					grantAt = observedAt.Add(-time.Millisecond)
					return DatabaseGrants{
						{Contract: store.ContractAPIRuntime, DatabaseOID: 16401, LoginOID: 16502, ObservedAt: grantAt},
						{Contract: store.ContractAPIReport, DatabaseOID: 16401, LoginOID: 16503, ObservedAt: grantAt},
					}
				},
			}
			owner := mustTestOwner(t, config, reader, observer).(*walOwner)
			if mode != "production" {
				lazy, release, err := newLazyKindOwner(t.Context(), config, func(context.Context) (AdmissionReader, StreamObserver, func() error, error) {
					return reader, observer, func() error { return nil }, nil
				})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = release() })
				owner = lazy
			}
			owner.readiness = &ownerReadiness{ctx: t.Context(), changed: make(chan struct{})}
			var handler http.Handler = owner
			if mode == "kind remote" {
				handler = testKindPublicationAPI(t, config, owner.answerKindObservation)
			}
			state := testOwnerTLS(t, newAuthorityTestCA(t))
			assertReadiness := func(packet wireRequest, want string) {
				t.Helper()
				result := callKindPublication(t, t.Context(), handler, state, packet)
				reply, err := decodeReadinessResponse(result.Body.Bytes(), packet, config.Profile)
				if result.Code != http.StatusOK || err != nil || reply.Status != want {
					t.Fatalf("HTTP %d, want %s: %s (%v)", result.Code, want, result.Body, err)
				}
				stamp, err := reply.validateObservation(time.Now())
				if err != nil || want == primaryUnavailable && !stamp.IsZero() || want != primaryUnavailable && !stamp.Equal(grantAt) {
					t.Fatalf("invalid catalog observation for %s: %v, %v", want, stamp, err)
				}
			}
			runtime := runtimeReadinessPacket(a, store.ContractAPIRuntime, "16502")
			report := runtimeReadinessPacket(a, store.ContractAPIReport, "16503")
			assertReadiness(runtime, primaryUnavailable)
			if reads != 0 || samples != 0 {
				t.Fatalf("empty publication triggered %d admission reads and %d stream samples", reads, samples)
			}
			owner.reconcileReadiness(t.Context())
			assertReadiness(runtime, readinessReady)
			assertReadiness(report, readinessReady)
			lagging := report
			lagging.InsertLSN = "B/11"
			assertReadiness(lagging, durabilityUnavailable)
			for _, modify := range []func(*wireRequest){
				func(p *wireRequest) { p.DatabaseOID = "16402" },
				func(p *wireRequest) { p.LoginOID = "16503" },
				func(p *wireRequest) { p.Primary.Timeline = "000000FF" },
			} {
				wrong := runtime
				modify(&wrong)
				assertReadiness(wrong, primaryUnavailable)
			}
			owner.readiness.publication.grants[0].ObservedAt = time.Now().Add(-readinessMaxAge)
			assertReadiness(runtime, primaryUnavailable)
			assertReadiness(report, readinessReady)
			owner.readiness.publication.observedAt = time.Now().Add(-readinessMaxAge)
			assertReadiness(report, primaryUnavailable)
			if reads != 2 || samples != 1 {
				t.Fatalf("readiness triggered additional work: %d admission reads and %d stream samples", reads, samples)
			}
		})
	}
}

func TestRuntimeWALContractsRequireAPICaller(t *testing.T) {
	config := testOwnerConfig()
	ca := newAuthorityTestCA(t)
	const proxyURI = "spiffe://infra.example/proxy"
	cert := ca.issue(t, x509.ExtKeyUsageClientAuth, "", proxyURI)
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	proxy := &tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf, ca.cert}}}
	pinnedProxy := testPinnedWALCaller(t, proxyURI, cert)
	pinnedProxy.Role = "proxy"
	config.AllowedCallers = []OwnerCaller{pinnedProxy}
	owner := mustTestOwner(t, config, admissionReaderFunc(stableTestAdmission), streamObserverFunc(stableTestStream))
	api := testOwnerTLS(t, ca)
	for _, contract := range []store.DatabaseContract{store.ContractAPIRuntime, store.ContractAPIReport} {
		probe := runtimeReadinessPacket(testAdmission(), contract, "16502")
		open := testOwnerPacket(contractOpenPhase)
		open.wireContract = probe.wireContract
		confirm := testOwnerPacket(confirmPhase)
		confirm.Phase, confirm.wireContract = contractConfirmPhase, probe.wireContract
		for _, packet := range []wireRequest{probe, open, confirm} {
			for _, caller := range []*tls.ConnectionState{proxy, nil} {
				if result := callKindPublication(t, t.Context(), owner, caller, packet); result.Code != http.StatusForbidden {
					t.Fatalf("%s %s returned %d for a caller outside the API", contract, packet.Phase, result.Code)
				}
			}
			want := http.StatusServiceUnavailable // No reconciliation has published the grant yet.
			if packet.Phase == contractReadinessPhase {
				want = http.StatusOK
			}
			if result := callKindPublication(t, t.Context(), owner, api, packet); result.Code != want {
				t.Fatalf("API %s %s returned %d, want %d", contract, packet.Phase, result.Code, want)
			}
		}
	}
}

// Reading the caller context signals that the first publication has been sampled.
type runtimeReadinessWaitContext struct {
	context.Context
	firstCheck chan struct{}
}

func (c runtimeReadinessWaitContext) Err() error {
	select {
	case <-c.firstCheck:
	default:
		close(c.firstCheck)
	}
	return c.Context.Err()
}

func TestRuntimeWALReadinessRechecksGrantAndAdmissionAfterWaiting(t *testing.T) {
	a := testAdmission()
	packet := runtimeReadinessPacket(a, store.ContractAPIRuntime, "16502")
	*packet.WaitMillis = int(readinessMaxWait.Milliseconds())
	for _, trial := range []struct {
		name   string
		update func(*walVerification)
		want   string
	}{
		{"same grant", func(*walVerification) {}, readinessReady},
		{"withdrawn grant", func(o *walVerification) { o.readiness.publication.grants = DatabaseGrants{} }, primaryUnavailable},
		{"replaced login", func(o *walVerification) { o.readiness.publication.grants[0].LoginOID++ }, primaryUnavailable},
		{"superseded admission", func(o *walVerification) { o.latest.Revision++ }, primaryUnavailable},
		{"new generation", func(o *walVerification) {
			o.latest.Generation++
			o.readiness.publication.admission = o.latest
		}, primaryUnavailable},
	} {
		t.Run(trial.name, func(t *testing.T) {
			now := time.Now()
			owner := &walVerification{timeout: defaultTimeout, latest: a, usable: true}
			owner.readiness = &ownerReadiness{ctx: t.Context(), changed: make(chan struct{}), publication: readinessPublication{
				admission: a, primary: wirePrimary(a.Primary), observedAt: now, flush: parseLSN("B/F"),
				grants: DatabaseGrants{{Contract: store.ContractAPIRuntime, DatabaseOID: 16401, LoginOID: 16502, ObservedAt: now}},
			}}
			ctx := runtimeReadinessWaitContext{Context: t.Context(), firstCheck: make(chan struct{})}
			reply := make(chan wireReadinessResponse, 1)
			go func() { reply <- owner.readReadiness(ctx, packet) }()
			select {
			case <-ctx.firstCheck:
			case <-time.After(time.Second):
				t.Fatal("readiness did not read the first publication")
			}
			owner.mu.Lock()
			owner.readiness.publication.flush = parseLSN("B/10")
			trial.update(owner)
			owner.readiness.notifyLocked()
			owner.mu.Unlock()
			if got := <-reply; got.Status != trial.want {
				t.Fatalf("readiness after publication update = %q, want %q", got.Status, trial.want)
			}
		})
	}
}

func TestReadinessTransmitsOnlySessionIdentity(t *testing.T) {
	a := testAdmission()
	for _, packet := range []wireRequest{
		testReadinessPacket(a, "B/10", 0),
		runtimeReadinessPacket(a, store.ContractAPIRuntime, "16502"),
		runtimeReadinessPacket(a, store.ContractAPIReport, "16503"),
	} {
		t.Run(packet.Phase+string(packet.Contract), func(t *testing.T) {
			raw := testOwnerBody(t, packet)
			expected := packet.Primary.identity()
			received, ok := decodeWALRequest([]byte(raw))
			if !ok || received.Primary.identity() != expected || received.Primary.standbyName() != "" ||
				received.Primary.FSYNC || received.Primary.FullPageWrites || received.Primary.SynchronousStandbyNames != "" ||
				received.Primary.Recovery || received.InsertLSN != packet.InsertLSN || received.wireContract != packet.wireContract {
				t.Fatal("readiness mixed a serving identity with the controller observation")
			}
			for _, field := range []string{`"fsync":true`, `"fullPageWrites":true`, `"recovery":false`,
				`"synchronousStandbyNames":"other"`, `"serverAddress":"10.0.0.8"`} {
				with := strings.Replace(raw, `"primary":{`, `"primary":{`+field+",", 1)
				if with == raw || strings.Contains(raw, strings.Split(field, ":")[0]+":") && !strings.HasPrefix(field, `"serverAddress"`) {
					t.Fatalf("unexpected primary shape for %s", field)
				}
				if _, ok := decodeWALRequest([]byte(with)); ok {
					t.Fatalf("accepted extra readiness field %s", field)
				}
			}
			for _, mutate := range []func(*wirePrimary){
				func(p *wirePrimary) { p.Timeline = "00000000" },
				func(p *wirePrimary) { p.ServerAddress = "0.0.0.0" },
				func(p *wirePrimary) { p.SystemIdentifier = "" },
				func(p *wirePrimary) { p.NodeName = "" },
			} {
				invalid := packet
				mutate(&invalid.Primary)
				if _, ok := decodeWALRequest([]byte(testOwnerBody(t, invalid))); ok {
					t.Fatal("accepted an invalid PostgreSQL endpoint")
				}
			}
		})
	}
	for _, phase := range []string{openPhase, confirmPhase} {
		packet := testOwnerPacket(phase)
		raw := testOwnerBody(t, packet)
		primary, _ := json.Marshal(packet.Primary)
		identity, _ := json.Marshal(packet.Primary.identity())
		if decoded, ok := decodeWALRequest([]byte(raw)); !ok || decoded.Primary != packet.Primary {
			t.Fatalf("lost full primary in %s", phase)
		}
		trimmed := strings.Replace(raw, string(primary), string(identity), 1)
		if _, ok := decodeWALRequest([]byte(trimmed)); ok || trimmed == raw {
			t.Fatalf("%s accepted the read-only session identity", phase)
		}
	}
}

func TestRuntimeWALReadinessWireScope(t *testing.T) {
	packet := runtimeReadinessPacket(testAdmission(), store.ContractAPIRuntime, "16502")
	request := testOwnerBody(t, packet)
	if _, ok := decodeWALRequest([]byte(request)); !ok {
		t.Fatal("valid contract readiness request rejected")
	}
	for _, change := range [][2]string{
		{contractReadinessPhase, readinessPhase},
		{string(store.ContractAPIRuntime), string(store.ContractCLILogin)},
		{`"16401"`, `"016401"`},
		{`"16502"`, `4294967296`},
		{`"waitMillis":0`, `"waitMillis":null`},
		{`"waitMillis":0`, `"waitMillis":1251`},
		{`"waitMillis":0`, `"waitMillis":0,"waitMillis":0`},
		{`"waitMillis":0`, `"generation":"23"`},
	} {
		bad := strings.Replace(request, change[0], change[1], 1)
		if _, ok := decodeWALRequest([]byte(bad)); ok {
			t.Errorf("accepted invalid request change %q to %q", change[0], change[1])
		}
	}
	grant := time.Now().Add(-time.Second)
	owner := &walVerification{profile: ProfileKindSingleNode, timeout: defaultTimeout, latest: testAdmission(), usable: true}
	owner.readiness = &ownerReadiness{ctx: t.Context(), changed: make(chan struct{}), publication: readinessPublication{
		admission: owner.latest, primary: packet.Primary, observedAt: time.Now(), flush: parseLSN(packet.InsertLSN),
		grants: DatabaseGrants{{Contract: packet.Contract, DatabaseOID: 16401, LoginOID: 16502, ObservedAt: grant}},
	}}
	raw, err := owner.respondLocal(t.Context(), packet)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = kindObservationBody(raw, packet, time.Now()); err != nil {
		t.Fatalf("valid scoped Kind response rejected: %v", err)
	}
	stamp := grant.UTC().Format(time.RFC3339Nano)
	for _, change := range [][2]string{
		{contractReadinessPhase, readinessPhase},
		{string(store.ContractAPIRuntime), string(store.ContractAPIReport)},
		{`"databaseOid":"16401"`, `"databaseOid":"16402"`},
		{`"loginOid":"16502"`, `"loginOid":"16503"`},
		{`"loginOid":"16502",`, ``},
		{`"loginOid":"16502"`, `"loginOid":null`},
		{`"loginOid":"16502"`, `"loginOid":"16502","loginOid":"16502"`},
		{`"contractObservedAt":"` + stamp + `",`, ``},
		{stamp, ""},
		{stamp, time.Now().Add(-readinessMaxAge).UTC().Format(time.RFC3339Nano)},
		{stamp, time.Now().Add(time.Second).UTC().Format(time.RFC3339Nano)},
		{readinessReady, primaryUnavailable},
	} {
		bad := bytes.Replace(raw, []byte(change[0]), []byte(change[1]), 1)
		if _, err := kindObservationBody(bad, packet, time.Now()); !errors.Is(err, errInvalidResponse) {
			t.Errorf("Kind accepted invalid response change %q to %q: %v", change[0], change[1], err)
		}
	}
}

func TestRuntimeWALReadinessClientUsesOnlyScopedPublication(t *testing.T) {
	scope := wireContract{Contract: store.ContractAPIRuntime, DatabaseOID: "16401", LoginOID: "16502"}
	grant := time.Now().Add(-time.Millisecond)
	grantStamp := grant.UTC().Format(time.RFC3339Nano)
	client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		packet := testRequest(t, r)
		if packet.Phase != contractReadinessPhase || packet.wireContract != scope || packet.WaitMillis == nil {
			t.Errorf("unexpected readiness request: %+v", packet)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reply := wireReadinessResponse{
			wireContract: scope, ContractObservedAt: &grantStamp,
			Version: packet.Version, RequestID: packet.RequestID, InstallationID: packet.InstallationID,
			Phase: packet.Phase, Profile: ProfileProduction, Status: readinessReady,
			ObservedAt: time.Now().UTC().Format(time.RFC3339Nano),
		}
		switch packet.InsertLSN {
		case "B/9":
			if *packet.WaitMillis != 0 {
				t.Errorf("catalog read waits for WAL: %+v", packet)
			}
		case "B/11":
			reply.Status = durabilityUnavailable
		case "B/12":
			reply.LoginOID = "16503"
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(reply); err != nil {
			t.Error(err)
		}
	})
	bound := client.ForDatabaseContract(store.ContractAPIRuntime, 16401, 16502).(contractAuthority)
	session := testPrimary()
	session.SynchronousStandbyNames, session.FSYNC, session.FullPageWrites = "", false, false
	if got, err := bound.ReadDatabaseGrant(t.Context(), store.WALBoundary{Primary: session, InsertLSN: "B/9"}); err != nil || !got.Equal(grant) {
		t.Fatalf("read catalog stamp = %v, %v", got, err)
	}
	for _, trial := range []struct {
		insert              string
		primary, durability error
	}{
		{"B/10", nil, nil},
		{"B/11", nil, errFlushUnproven},
		{"B/12", errInvalidResponse, nil},
	} {
		boundary := store.WALBoundary{Primary: session, InsertLSN: trial.insert}
		primary, durability := bound.ReadWALReadiness(t.Context(), boundary)
		if !errors.Is(primary, trial.primary) || !errors.Is(durability, trial.durability) {
			t.Errorf("readiness at %s = %v, %v, want %v, %v", trial.insert, primary, durability, trial.primary, trial.durability)
		}
	}
	unrelated := client.ForDatabaseContract(store.ContractCLILogin, 16401, 16502).(contractAuthority)
	if stamp, err := unrelated.ReadDatabaseGrant(t.Context(), store.WALBoundary{Primary: testPrimary(), InsertLSN: "B/9"}); !stamp.IsZero() || !errors.Is(err, store.ErrWALSampleIneligible) {
		t.Errorf("accepted a grant lookup for a different contract: %v, %v", stamp, err)
	}
}

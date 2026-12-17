// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/store"
)

const refreshedKindPrimaryAddress = "10.1.2.4"

type kindAddressRefreshTestObserver struct {
	streamObserverFunc
	enabled bool
}

func (o kindAddressRefreshTestObserver) observeKindAddress(ctx context.Context, a Admission, published string) ([]StreamObservation, error) {
	if !o.enabled || !validKindAddressChange(published, a.Primary.ServerAddress) {
		return nil, errPostgresUnproven
	}
	return o.ObserveStreams(ctx, a)
}

func kindAddressRefreshTestAdmission() Admission {
	a := testAdmission()
	a.Profile, a.Standby.Channel, a.Standby.Remote = ProfileKindSingleNode, "_cnpg_iori_postgres_2", false
	return a
}

func TestWALKindOwnerClientAddressRefresh(t *testing.T) {
	admission := kindAddressRefreshTestAdmission()
	config := testOwnerConfig()
	config.Profile = admission.Profile
	var liveAddress atomic.Value
	liveAddress.Store(admission.Primary.ServerAddress)
	handler := mustTestOwner(t, config,
		admissionReaderFunc(func(context.Context, string) (Admission, error) { return admission, nil }),
		kindAddressRefreshTestObserver{enabled: true, streamObserverFunc: func(_ context.Context, a Admission) ([]StreamObservation, error) {
			observed := testStreamObservation(a)
			observed.Primary.ServerAddress = liveAddress.Load().(string)
			a.Primary.ServerAddress = admission.Primary.ServerAddress
			if a != admission {
				t.Errorf("address refresh altered admitted evidence: %+v", a)
			}
			return []StreamObservation{observed}, nil
		}},
	)
	client := testClientForProfile(t, config.Profile, handler.ServeHTTP)
	oldBoundary := store.WALBoundary{Primary: admission.Primary, InsertLSN: "A/FFFFFFF0"}
	oldApproval, err := client.Open(t.Context(), oldBoundary.Primary)
	if err != nil || oldApproval.Primary != oldBoundary.Primary || oldApproval.Generation != admission.Generation {
		t.Fatalf("Open before refresh = %+v, %v", oldApproval, err)
	}
	if err := client.Confirm(t.Context(), oldApproval, oldBoundary); err != nil {
		t.Fatalf("Confirm before refresh: %v", err)
	}

	liveAddress.Store(refreshedKindPrimaryAddress)
	if err := client.Confirm(t.Context(), oldApproval, oldBoundary); !errors.Is(err, errUnavailable) {
		t.Fatalf("Confirm for obsolete primary address = %v", err)
	}
	newBoundary := oldBoundary
	newBoundary.Primary.ServerAddress = refreshedKindPrimaryAddress
	if err := client.Confirm(t.Context(), oldApproval, newBoundary); !errors.Is(err, store.ErrWALSampleIneligible) {
		t.Fatalf("Confirm with original Open and refreshed boundary = %v", err)
	}
	wrongPrimary := newBoundary.Primary
	wrongPrimary.ServerAddress = "10.1.2.5"
	if _, err := client.Open(t.Context(), wrongPrimary); !errors.Is(err, errUnavailable) {
		t.Fatalf("Open at an unobserved address = %v", err)
	}
	newApproval, err := client.Open(t.Context(), newBoundary.Primary)
	want := store.WALApproval{Generation: admission.Generation, Primary: newBoundary.Primary, Standby: admission.Standby.Channel}
	if err != nil || newApproval != want {
		t.Fatalf("Open after refresh = %+v, %v, want %+v", newApproval, err, want)
	}
	if err := client.Confirm(t.Context(), newApproval, newBoundary); err != nil {
		t.Fatalf("Confirm after refresh: %v", err)
	}
}

func TestWALOwnerRejectsUnapprovedKindAddressRefresh(t *testing.T) {
	for _, tt := range []struct {
		name       string
		profile    Profile
		enabled    bool
		static     bool
		admittedIP string
	}{
		{name: "implicit production", enabled: true},
		{name: "explicit production", profile: ProfileProduction, enabled: true},
		{name: "static observer", profile: ProfileKindSingleNode, static: true},
		{name: "observer opted out", profile: ProfileKindSingleNode},
		{name: "noncanonical admitted IP", profile: ProfileKindSingleNode, enabled: true, admittedIP: "FD00::1"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := kindAddressRefreshTestAdmission()
			a.Profile, a.Standby.Remote = tt.profile, tt.profile != ProfileKindSingleNode
			if tt.admittedIP != "" {
				a.Primary.ServerAddress = tt.admittedIP
			}
			packet := testOwnerPacket(confirmPhase)
			packet.Primary.ServerAddress, packet.StandbyChannel = refreshedKindPrimaryAddress, a.Standby.Channel
			observe := failOnAddressRefreshObservation(t)
			var observer StreamObserver = kindAddressRefreshTestObserver{enabled: tt.enabled, streamObserverFunc: observe}
			if tt.static {
				observer = observe
			}
			owner := newAddressRefreshTestOwner(t, a, observer)
			if _, ok := owner.verify(t.Context(), packet); ok {
				t.Fatal("unauthorized address refresh was approved")
			}
		})
	}
}

func TestWALOwnerRequiresExactKindRefreshPacket(t *testing.T) {
	for _, tt := range []struct {
		name   string
		change func(*wireRequest)
	}{
		{"wrong node", func(p *wireRequest) { p.Primary.NodeName = "different" }},
		{"wrong system identifier", func(p *wireRequest) { p.Primary.SystemIdentifier = "17" }},
		{"wrong timeline", func(p *wireRequest) { p.Primary.Timeline = "0000000B" }},
		{"wrong synchronous standbys", func(p *wireRequest) { p.Primary.SynchronousStandbyNames = `"remote-west"` }},
		{"recovery", func(p *wireRequest) { p.Primary.Recovery = true }},
		{"fsync off", func(p *wireRequest) { p.Primary.FSYNC = false }},
		{"full page writes off", func(p *wireRequest) { p.Primary.FullPageWrites = false }},
		{"wrong generation", func(p *wireRequest) { p.Generation = "24" }},
		{"wrong channel", func(p *wireRequest) { p.StandbyChannel = "different" }},
		{"IP alias", func(p *wireRequest) { p.Primary.ServerAddress = "::ffff:10.1.2.4" }},
		{"noncanonical IP", func(p *wireRequest) { p.Primary.ServerAddress = "FD00::1" }},
		{"multicast IP", func(p *wireRequest) { p.Primary.ServerAddress = "224.0.0.1" }},
		{"broadcast IP", func(p *wireRequest) { p.Primary.ServerAddress = "255.255.255.255" }},
		{"unspecified IP", func(p *wireRequest) { p.Primary.ServerAddress = "0.0.0.0" }},
		{"IP with zone", func(p *wireRequest) { p.Primary.ServerAddress = "fd00::1%eth0" }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := kindAddressRefreshTestAdmission()
			owner := newAddressRefreshTestOwner(t, a, kindAddressRefreshTestObserver{
				enabled: true, streamObserverFunc: failOnAddressRefreshObservation(t),
			})
			packet := testOwnerPacket(confirmPhase)
			packet.Primary.ServerAddress, packet.StandbyChannel = refreshedKindPrimaryAddress, a.Standby.Channel
			tt.change(&packet)
			if _, ok := owner.verify(t.Context(), packet); ok {
				t.Fatal("mismatched packet was approved")
			}
		})
	}
}

func failOnAddressRefreshObservation(t *testing.T) streamObserverFunc {
	t.Helper()
	return func(context.Context, Admission) ([]StreamObservation, error) {
		t.Error("ineligible refresh reached stream observer")
		return nil, nil
	}
}

func newAddressRefreshTestOwner(t *testing.T, a Admission, observer StreamObserver) *walOwner {
	t.Helper()
	config := testOwnerConfig()
	config.Profile = a.Profile
	return mustTestOwner(t, config,
		admissionReaderFunc(func(context.Context, string) (Admission, error) { return a, nil }), observer,
	).(*walOwner)
}

func TestWALKindOwnerRechecksOriginalGrantDuringRefreshedCatchup(t *testing.T) {
	for _, tt := range []struct {
		name          string
		quorumChange  int
		changeSample  func(*StreamObservation)
		wantReads     int
		wantSamples   int
		wantConfirmed bool
	}{
		{name: "same sender caught up", wantReads: 3, wantSamples: 2, wantConfirmed: true},
		{name: "published IP changed before retry", quorumChange: 2, wantReads: 2, wantSamples: 1},
		{name: "published IP changed after retry", quorumChange: 3, wantReads: 3, wantSamples: 2},
		{name: "live IP changed", changeSample: func(s *StreamObservation) { s.Primary.ServerAddress = "10.1.2.5" }, wantReads: 2, wantSamples: 2},
		{name: "sender replaced", changeSample: func(s *StreamObservation) { s.SenderPID++ }, wantReads: 2, wantSamples: 2},
		{name: "channel changed", changeSample: func(s *StreamObservation) { s.Channel = "different" }, wantReads: 2, wantSamples: 2},
		{name: "flush regressed", changeSample: func(s *StreamObservation) { s.FlushLSN = "A/FFFFFFEE" }, wantReads: 2, wantSamples: 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			admission := kindAddressRefreshTestAdmission()
			config := testOwnerConfig()
			config.Profile = admission.Profile
			packet := testOwnerPacket(confirmPhase)
			packet.Primary.ServerAddress, packet.StandbyChannel = refreshedKindPrimaryAddress, admission.Standby.Channel
			serving := admission
			serving.Primary.ServerAddress = refreshedKindPrimaryAddress
			senderStartedAt := time.Now().Add(-time.Minute)
			var reads, samples int
			handler := mustTestOwner(t, config,
				admissionReaderFunc(func(context.Context, string) (Admission, error) {
					reads++
					if reads == tt.quorumChange {
						return serving, nil
					}
					return admission, nil
				}),
				kindAddressRefreshTestObserver{enabled: true, streamObserverFunc: func(_ context.Context, a Admission) ([]StreamObservation, error) {
					samples++
					if a != serving {
						t.Errorf("sample %d used %+v, want %+v", samples, a, serving)
					}
					s := testStreamObservation(a)
					s.SenderPID, s.SenderStartedAt = 42, senderStartedAt
					if samples == 1 {
						s.FlushLSN = "A/FFFFFFEF"
					} else if tt.changeSample != nil {
						tt.changeSample(&s)
					}
					return []StreamObservation{s}, nil
				}},
			)
			owner := handler.(*walOwner)
			reply, ok := owner.verify(t.Context(), packet)
			if ok != tt.wantConfirmed || reads != tt.wantReads || samples != tt.wantSamples {
				t.Fatalf("Confirm = %v after %d reads and %d samples, want %v after %d reads and %d samples",
					ok, reads, samples, tt.wantConfirmed, tt.wantReads, tt.wantSamples)
			}
			if ok && (reply.Approval != admission.approval() || reply.ServingAddress == nil ||
				*reply.ServingAddress != refreshedKindPrimaryAddress || !reply.Flush.proves(admission.approval(), parseLSN(packet.InsertLSN))) {
				t.Fatalf("Confirm changed the quorum approval or lost the refreshed flush proof: %+v", reply)
			}
		})
	}
}

func TestWALOwnerRejectsServingAddressInRequest(t *testing.T) {
	state := testOwnerTLS(t, newAuthorityTestCA(t))
	a := kindAddressRefreshTestAdmission()
	handler := newAddressRefreshTestOwner(t, a, kindAddressRefreshTestObserver{
		enabled: true, streamObserverFunc: failOnAddressRefreshObservation(t),
	})
	for _, phase := range []string{openPhase, confirmPhase} {
		packet := testOwnerPacket(phase)
		body := testOwnerBody(t, packet)
		body = `{"servingAddress":"10.1.2.4",` + body[1:]
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, testOwnerRequest(t.Context(), state, body))
		if response.Code != http.StatusBadRequest {
			t.Errorf("%s accepted response-only field: %d %s", phase, response.Code, response.Body)
		}
	}
}

func TestWALClientRequiresStrictServingAddressResponse(t *testing.T) {
	servingAddress := refreshedKindPrimaryAddress
	const servingKey = `"servingAddress"`
	for _, tt := range []struct {
		name    string
		profile Profile
		mutate  func(string) string
		wantErr error
	}{
		{name: "valid Kind", profile: ProfileKindSingleNode},
		{name: "default production", wantErr: errInvalidResponse},
		{name: "explicit production", profile: ProfileProduction, wantErr: errInvalidResponse},
		{name: "missing on changed IP", profile: ProfileKindSingleNode, wantErr: errApprovalChanged, mutate: func(body string) string {
			return strings.Replace(body, `,`+servingKey+`:"10.1.2.4"`, "", 1)
		}},
		{name: "duplicate", profile: ProfileKindSingleNode, wantErr: errInvalidResponse, mutate: func(body string) string {
			return `{` + servingKey + `:"10.1.2.4",` + body[1:]
		}},
		{name: "case alias", profile: ProfileKindSingleNode, wantErr: errInvalidResponse, mutate: func(body string) string {
			return strings.Replace(body, servingKey, `"ServingAddress"`, 1)
		}},
		{name: "unknown field", profile: ProfileKindSingleNode, wantErr: errInvalidResponse, mutate: func(body string) string {
			return `{"unexpected":true,` + body[1:]
		}},
		{name: "missing required field", profile: ProfileKindSingleNode, wantErr: errInvalidResponse, mutate: func(body string) string {
			return strings.Replace(body, `"version":1,`, "", 1)
		}},
		{name: "redundant canonical address", profile: ProfileKindSingleNode, wantErr: errInvalidResponse, mutate: replaceServingAddress(`"10.1.2.3"`)},
		{name: "address differs from packet", profile: ProfileKindSingleNode, wantErr: errApprovalChanged, mutate: replaceServingAddress(`"10.1.2.5"`)},
		{name: "null", profile: ProfileKindSingleNode, wantErr: errInvalidResponse, mutate: replaceServingAddress(`null`)},
		{name: "empty", profile: ProfileKindSingleNode, wantErr: errInvalidResponse, mutate: replaceServingAddress(`""`)},
		{name: "number", profile: ProfileKindSingleNode, wantErr: errInvalidResponse, mutate: replaceServingAddress(`42`)},
		{name: "hostname", profile: ProfileKindSingleNode, wantErr: errInvalidResponse, mutate: replaceServingAddress(`"database.example"`)},
		{name: "noncanonical IP", profile: ProfileKindSingleNode, wantErr: errInvalidResponse, mutate: replaceServingAddress(`"FD00::1"`)},
		{name: "IPv4 alias", profile: ProfileKindSingleNode, wantErr: errInvalidResponse, mutate: replaceServingAddress(`"::ffff:10.1.2.4"`)},
		{name: "multicast IP", profile: ProfileKindSingleNode, wantErr: errInvalidResponse, mutate: replaceServingAddress(`"ff02::1"`)},
		{name: "different timeline", profile: ProfileKindSingleNode, wantErr: errApprovalChanged, mutate: func(body string) string {
			return strings.Replace(body, `"timeline":"0000000A"`, `"timeline":"0000000B"`, 1)
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client := testClientForProfile(t, tt.profile, func(w http.ResponseWriter, req *http.Request) {
				packet := testRequest(t, req)
				reply := testReply(packet)
				reply.ServingAddress = &servingAddress
				reply.Approval.Standby.Remote = tt.profile != ProfileKindSingleNode
				raw, err := json.Marshal(reply)
				if err != nil {
					t.Errorf("encode fixture response: %v", err)
					return
				}
				body := string(raw)
				if tt.mutate != nil {
					body = tt.mutate(body)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, body)
			})
			primary := testPrimary()
			primary.ServerAddress = servingAddress
			want := store.WALApproval{Generation: 23, Primary: primary, Standby: testChannel}
			got, err := client.Open(t.Context(), primary)
			if !errors.Is(err, tt.wantErr) || (tt.wantErr == nil && got != want) || (tt.wantErr != nil && got != (store.WALApproval{})) {
				t.Fatalf("Open = %+v, %v, expected error %v", got, err, tt.wantErr)
			}
			if err := client.Confirm(t.Context(), want, store.WALBoundary{Primary: primary, InsertLSN: "A/FFFFFFF0"}); !errors.Is(err, tt.wantErr) {
				t.Fatalf("Confirm = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func replaceServingAddress(value string) func(string) string {
	return func(body string) string {
		return strings.Replace(body, `"servingAddress":"10.1.2.4"`, `"servingAddress":`+value, 1)
	}
}

func TestWALKindClientTracksCanonicalApprovalAcrossAddressRefresh(t *testing.T) {
	var requests atomic.Int32
	client := testClientForProfile(t, ProfileKindSingleNode, func(w http.ResponseWriter, req *http.Request) {
		packet := testRequest(t, req)
		reply := testReply(packet)
		reply.Approval.Standby.Remote = false
		reply.ServingAddress = &packet.Primary.ServerAddress
		switch requests.Add(1) {
		case 3:
			reply.Approval.Primary.ServerAddress = "10.1.2.6"
		case 5:
			reply.Approval.Generation = "24"
			unrequested := "10.1.2.7"
			reply.ServingAddress = &unrequested
		case 7:
			reply.Approval.Generation = "24"
		}
		writeReply(t, w, reply)
	})
	for _, tt := range []struct {
		name, address string
		generation    uint64
		wantErr       error
	}{
		{name: "first address", address: refreshedKindPrimaryAddress, generation: 23},
		{name: "next address with same canonical grant", address: "fd00::123", generation: 23},
		{name: "canonical address equivocation", address: "fd00::123", wantErr: errApprovalChanged},
		{name: "original grant remains conflicted", address: "fd00::123", wantErr: errApprovalChanged},
		{name: "new grant advances high water but does not match packet", address: "fd00::123", wantErr: errApprovalChanged},
		{name: "older generation still denied", address: "fd00::123", wantErr: errApprovalChanged},
		{name: "new granted generation opens matching packet", address: "fd00::123", generation: 24},
	} {
		t.Run(tt.name, func(t *testing.T) {
			primary := testPrimary()
			primary.ServerAddress = tt.address
			approval, err := client.Open(t.Context(), primary)
			if !errors.Is(err, tt.wantErr) || approval.Generation != tt.generation || (err == nil && approval.Primary != primary) {
				t.Fatalf("Open = %+v, %v, want generation %d, error %v", approval, err, tt.generation, tt.wantErr)
			}
		})
	}
}

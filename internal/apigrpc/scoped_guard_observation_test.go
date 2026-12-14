// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apigrpc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

func TestScopedGuardLifecycleIsolatesPrivateAdmission(t *testing.T) {
	ca := issueCertificate(t, 1, nil, 0)
	apiURI, _ := url.Parse("spiffe://site.test/observation-api")
	guardURI, _ := url.Parse("spiffe://site.test/guard")
	effectURI, _ := url.Parse("spiffe://site.test/effect")
	api := issueCertificate(t, 2, &ca, x509.ExtKeyUsageServerAuth, apiURI)
	guard := issueCertificate(t, 3, &ca, x509.ExtKeyUsageClientAuth, guardURI)
	effect := issueCertificate(t, 4, &ca, x509.ExtKeyUsageClientAuth, effectURI)
	roots := x509.NewCertPool()
	roots.AddCert(ca.Leaf)
	effectProfile := ControllerProfile{PeerURI: effectURI.String(), SubjectID: "service_account:controller",
		AccountID: "account-a", ClientID: "effect-client"}
	guardProfile := effectProfile
	guardProfile.PeerURI, guardProfile.ClientID = guardURI.String(), "guard-client"
	slot, _ := scopedObservationFixture(t, effectProfile)

	var beginCalls, sealCalls, ownerChecks, freshBearers, credentials atomic.Int32
	slot.Guard = &ScopedGuardSlot{
		Profile: guardProfile,
		Begin: func(ctx context.Context, proof string) (workloadobservation.GuardOpenings, error) {
			beginCalls.Add(1)
			if _, bounded := ctx.Deadline(); !bounded {
				t.Error("Guard Begin ran without its private deadline")
			}
			switch proof {
			case "signed.begin":
				return workloadobservation.GuardOpenings{Openings: []string{"signed.opening"}, CloseHandle: "signed.close"}, nil
			case "signed.denied":
				return workloadobservation.GuardOpenings{}, ErrObservationGuardDenied
			default:
				return workloadobservation.GuardOpenings{}, errors.New("private backend diagnostic")
			}
		},
		Seal: func(_ context.Context, handle string, outcomes []workloadobservation.ObservationOutcome) (bool, error) {
			sealCalls.Add(1)
			if len(outcomes) != 1 || outcomes[0].Receipt != "signed.receipt" {
				t.Error("Guard Seal received changed outcomes")
			}
			switch handle {
			case "signed.close":
				return true, nil
			case "signed.denied":
				return false, nil
			case "signed.replay":
				return false, ErrObservationGuardConflict
			default:
				return false, walauthority.ErrObservationConflict
			}
		},
	}
	verify := scopedGuardWireVerifier(func(_ context.Context, cert *x509.Certificate, bearer string) (access.Actor, error) {
		var profile ControllerProfile
		switch {
		case cert.Equal(guard.Leaf) && bearer == "guard.manual":
			profile = guardProfile
		case cert.Equal(guard.Leaf) && strings.HasPrefix(bearer, "guard.fresh."):
			profile = guardProfile
			next := freshBearers.Add(1)
			if bearer != fmt.Sprintf("guard.fresh.%d", next) {
				t.Error("Guard reused a bearer across calls")
			}
		case cert.Equal(effect.Leaf) && bearer == "effect.current":
			profile = effectProfile
		default:
			return access.Actor{}, access.ErrUnauthenticated
		}
		return access.Actor{SubjectID: profile.SubjectID, ClientID: profile.ClientID, AccountID: profile.AccountID,
			ExpiresAt: time.Now().Add(time.Minute)}, nil
	})
	authorize := func(context.Context, workloadobservation.ObservationTarget) error {
		ownerChecks.Add(1)
		return errors.New("unexpected Effect check")
	}
	for _, field := range []string{"peer", "client"} {
		other := slot
		other.Guard = nil
		other.ID = "other-effect"
		other.Owner.Identity = "spiffe://site.test/other-effect-receipt"
		other.Profile.PeerURI, other.Profile.ClientID = "spiffe://site.test/other-effect", "other-effect-client"
		if field == "peer" {
			other.Profile.PeerURI = guardProfile.PeerURI
		} else {
			other.Profile.ClientID = guardProfile.ClientID
		}
		if _, err := NewScopedObservationHandler(verify, authorize, []ScopedObservationSlot{slot, other}); err == nil ||
			!strings.Contains(err.Error(), "separate mTLS peers and OAuth clients") {
			t.Fatalf("cross-slot %s collision was not rejected: %v", field, err)
		}
	}
	handler, err := NewScopedObservationHandler(verify, authorize, []ScopedObservationSlot{slot})
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewObservedWithScopedObservation(api, roots, verify, testController{}, testOperations{}, nil, nil, handler)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		if err := <-done; err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			t.Error(err)
		}
	})
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	origin := "https://" + net.JoinHostPort("localhost", port)
	post := func(cert tls.Certificate, path, packet, bearer string, want int) {
		t.Helper()
		protocols := new(http.Protocols)
		protocols.SetHTTP2(true)
		transport := &http.Transport{Protocols: protocols, TLSClientConfig: &tls.Config{RootCAs: roots,
			Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
		request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, origin+path, strings.NewReader(packet))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/json")
		if bearer != "" {
			request.Header.Set("Authorization", "Bearer "+bearer)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil || response.ProtoMajor != 2 || response.StatusCode != want ||
			strings.Contains(string(body), "private backend diagnostic") || strings.Contains(string(body), "raw-workload-oauth") {
			t.Fatalf("%s returned status %d or an unsafe response, want %d: %v", path, response.StatusCode, want, err)
		}
	}
	post(effect, ObservationBeginPath, `!`, "effect.current", http.StatusUnauthorized)
	post(effect, ObservationSealPath, `!`, "effect.current", http.StatusUnauthorized)
	post(effect, ObservationGuardPodClaimPath, `!`, "effect.current", http.StatusUnauthorized)
	post(guard, ObservationClaimPath, `!`, "guard.manual", http.StatusUnauthorized)
	post(guard, ObservationConfirmPath, `!`, "guard.manual", http.StatusUnauthorized)
	post(guard, ObservationBeginPath, `!`, "", http.StatusUnauthorized)
	post(guard, ObservationSealPath, `!`, "revoked", http.StatusUnauthorized)
	post(guard, ObservationGuardPodClaimPath, `!`, "guard.manual", http.StatusBadRequest)
	uninstalled, err := json.Marshal(ObservationClaimRequest{Slot: slot.ID, Opening: "signed.pod", Step: 2,
		Selector: scopedTestDigest, Predecessors: []workloadobservation.ObservationOutcome{{Receipt: "signed.projection"}}})
	if err != nil {
		t.Fatal(err)
	}
	post(guard, ObservationGuardPodClaimPath, string(uninstalled), "guard.manual", http.StatusForbidden)
	post(guard, ObservationBeginPath, `{"slot":"effect-slot","proof":"signed.begin","bearer":"raw-workload-oauth"}`, "guard.manual", http.StatusBadRequest)
	post(guard, ObservationBeginPath, `{"slot":"effect-slot","proof":"signed.denied","proof":"signed.begin"}`, "guard.manual", http.StatusBadRequest)
	post(guard, ObservationSealPath, `{"slot":"effect-slot","closeHandle":"signed.close","outcomes":[],"owner":"foreign"}`, "guard.manual", http.StatusBadRequest)
	post(guard, ObservationBeginPath, `{"slot":"foreign-slot","proof":"signed.begin"}`, "guard.manual", http.StatusForbidden)
	post(guard, ObservationBeginPath, `{"slot":"effect-slot","proof":"`+strings.Repeat("a", maxObservationGuardBeginPacket)+`"}`, "guard.manual", http.StatusRequestEntityTooLarge)
	if beginCalls.Load() != 0 || sealCalls.Load() != 0 || ownerChecks.Load() != 0 {
		t.Fatal("a malformed or cross-role request reached an observation callback")
	}
	post(guard, ObservationBeginPath, `{"slot":"effect-slot","proof":"signed.unavailable"}`, "guard.manual", http.StatusServiceUnavailable)
	client, err := NewObservationGuardClient(ObservationOwnerClientConfig{
		Owner: ownerhttp.Config{Origin: origin, PeerURI: apiURI.String(), RootCAs: roots, ClientCertificate: guard, Timeout: 2 * time.Second},
		Slot:  slot.ID, Credential: func(context.Context) (string, error) { return fmt.Sprintf("guard.fresh.%d", credentials.Add(1)), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	opened, err := client.Begin(t.Context(), "signed.begin")
	if err != nil || opened.CloseHandle != "signed.close" || len(opened.Openings) != 1 || opened.Openings[0] != "signed.opening" {
		t.Fatalf("valid Guard Begin was rejected: %v", err)
	}
	if denied, err := client.Begin(t.Context(), "signed.denied"); err != ErrObservationGuardDenied || denied.CloseHandle != "" {
		t.Fatalf("checked denial was not explicit: %v", err)
	}
	for _, tc := range []struct {
		handle    string
		confirmed bool
		wantErr   error
	}{
		{opened.CloseHandle, true, nil},
		{"signed.denied", false, nil},
		{"signed.replay", false, ErrObservationGuardConflict},
		{"signed.possibly-stale", false, ownerhttp.ErrUnavailable},
	} {
		got, err := client.Seal(t.Context(), tc.handle, []workloadobservation.ObservationOutcome{{Receipt: "signed.receipt"}})
		if got != tc.confirmed || err != tc.wantErr {
			t.Fatalf("%s result = %t, %v, want %t, %v", tc.handle, got, err, tc.confirmed, tc.wantErr)
		}
	}
	if _, err := client.Begin(t.Context(), strings.Repeat("x", workloadgrant.MaxProofBytes+1)); err != ownerhttp.ErrInvalidRequest {
		t.Fatal("oversized proof reached the Guard transport")
	}
	if credentials.Load() != 6 || freshBearers.Load() != 6 || beginCalls.Load() != 3 || sealCalls.Load() != 4 {
		t.Fatal("Guard changes broke private callback or credential counts")
	}
}

type scopedGuardWireVerifier func(context.Context, *x509.Certificate, string) (access.Actor, error)

func (v scopedGuardWireVerifier) VerifyController(ctx context.Context, cert *x509.Certificate, bearer string) (access.Actor, error) {
	return v(ctx, cert, bearer)
}

func (scopedGuardWireVerifier) verifyScopedObservationProfile(context.Context, *x509.Certificate, ControllerProfile) error {
	// These wire tests exercise the Guard lifecycle, never an Effect confirmation.
	return access.ErrUnavailable
}

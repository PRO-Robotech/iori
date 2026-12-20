// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"errors"
	"testing"

	"github.com/PRO-Robotech/iori/internal/platformsecrets"
)

func TestPortalOAuthPublisherRecoversAStagedReceiptWithoutReadingSecrets(t *testing.T) {
	f := newPortalOAuthFixture(t)
	f.blockSeal, f.dropReply = true, true
	f.store.dropWrite = true
	if id, err := ReconcileOpenBaoPortalClient(t.Context(), f.cfg, &f.store, f.prepare); err != PortalEnrollmentReceiptPublish || id != "" {
		t.Fatalf("lost seal should leave the staged receipt: %q, %v", id, err)
	}
	if id, err := ReadSealedOAuthPortalClient(t.Context(), f.cfg); !errors.Is(err, ErrPortalOAuthReceiptPending) || id != "" {
		t.Fatalf("gateway observed a staged client: %q, %v", id, err)
	}
	f.mu.Lock()
	f.blockSeal = false
	f.mu.Unlock()
	for range 2 {
		if id, err := ReconcileOpenBaoPortalClient(t.Context(), f.cfg, &f.store, nil); err != nil || id != testPortalClientID {
			t.Fatalf("controller did not recover from staged metadata: %v", err)
		}
		if id, err := ReadSealedOAuthPortalClient(t.Context(), f.cfg); err != nil || id != testPortalClientID {
			t.Fatalf("gateway did not observe the sealed client: %v", err)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.store.mu.Lock()
	defer f.store.mu.Unlock()
	if f.creates.Load() != 1 || f.prepared.Load() != 1 || f.updates != 3 || f.store.writes != 1 || f.store.privateReads != 0 {
		t.Fatal("replay reissued the OAuth client or read its private credential")
	}
}

func TestPortalOAuthPublisherRefusesPartialOrForeignState(t *testing.T) {
	for _, scenario := range []string{"stage lost", "credential lost", "foreign binding", "foreign claim"} {
		t.Run(scenario, func(t *testing.T) {
			f := newPortalOAuthFixture(t)
			f.blockStage = scenario == "stage lost"
			f.blockSeal = true
			if id, err := ReconcileOpenBaoPortalClient(t.Context(), f.cfg, &f.store, f.prepare); err == nil || id != "" {
				t.Fatal("an incomplete receipt became visible")
			}
			f.mu.Lock()
			f.store.mu.Lock()
			f.blockStage, f.blockSeal = false, false
			switch scenario {
			case "credential lost":
				f.store.credentials = platformsecrets.OAuthEnrollmentCredentials{}
			case "foreign binding":
				f.marker.Data[pendingBindingKey] = "0" + f.marker.Data[pendingBindingKey]
			case "foreign claim":
				f.store.claim.Binding = "0" + f.store.claim.Binding
			}
			f.store.mu.Unlock()
			f.mu.Unlock()
			if id, err := ReconcileOpenBaoPortalClient(t.Context(), f.cfg, &f.store, f.prepare); err == nil || id != "" {
				t.Fatal("invalid or missing data authorized an OAuth receipt")
			}
			if id, err := ReadSealedOAuthPortalClient(t.Context(), f.cfg); err == nil || id != "" || f.creates.Load() != 1 {
				t.Fatal("a failed repair published the client or retried its creation")
			}
		})
	}
}

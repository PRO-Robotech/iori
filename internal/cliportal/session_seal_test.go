// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"bytes"
	"errors"
	"net/netip"
	"reflect"
	"testing"
	"time"
)

func storageTestScope() sessionScope {
	return sessionScope{
		InstallationID: "iori-installation", Issuer: "https://kaname.example.test:9096",
		Audience: "https://api.example.test", ClientID: "oic-00000000000000001",
		Configuration: SessionConfig{PortalOrigin: "https://api.example.test",
			APIOrigins: []string{"https://api.example.test", "https://iori.example.test"}, AllowedACRs: []string{"2", "1"}},
	}
}

func storageTestKeys(t *testing.T, active string) *sessionKeys {
	t.Helper()
	keys, err := newSessionKeys(active, map[string][]byte{
		"prior": bytes.Repeat([]byte{1}, 32), "current": bytes.Repeat([]byte{2}, 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

func TestDurableCLISessionScopeAndSealing(t *testing.T) {
	const bearer = "synthetic-bearer-never-in-cleartext"
	profile := storageTestScope()
	scope, err := profile.digest()
	if err != nil {
		t.Fatal(err)
	}
	shuffled := profile
	shuffled.Configuration.APIOrigins = []string{"https://iori.example.test", "https://api.example.test"}
	shuffled.Configuration.AllowedACRs = []string{"1", "2"}
	if canonical, err := shuffled.digest(); err != nil || canonical != scope {
		t.Fatal("replicas disagree on the digest of the exact login profile")
	}
	other := profile
	other.ClientID = "oic-00000000000000002"
	otherScope, err := other.digest()
	if err != nil || otherScope == scope {
		t.Fatal("distinct configured client reused the primary scope")
	}
	prior, current := storageTestKeys(t, "prior"), storageTestKeys(t, "current")
	peer := netip.MustParseAddr("192.0.2.1")
	active, readable := current.peerDigests(scope, peer)
	mapped, _ := current.peerDigests(scope, netip.MustParseAddr("::ffff:192.0.2.1"))
	foreign, _ := current.peerDigests(otherScope, peer)
	priorPeer, _ := prior.peerDigests(scope, peer)
	if !bytes.Equal(active, mapped) || bytes.Equal(active, foreign) || len(readable) != 2 || bytes.Equal(active, priorPeer) {
		t.Fatal("durable quota key is not scoped to the profile and peer")
	}
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	entry := &session{
		id: s256("session"), phase: waitingOAuth, expiresAt: now.Add(sessionLifetime), browserID: s256("browser"),
		oauthState: s256("state"), oauthVerifier: s256("OAuth verifier"),
		request: SessionRequest{State: s256("client state"), CodeChallenge: s256("challenge"), ACR: "2",
			APIOrigin: profile.Configuration.APIOrigins[0], Callback: "http://127.0.0.1:9876/iori-cli/" + s256("callback")},
	}
	for _, phase := range []phase{waitingOAuth, waitingApproval} {
		if phase == waitingApproval {
			entry.phase = waitingApproval
			entry.oauthState, entry.oauthVerifier = "", ""
			entry.csrf = s256("CSRF")
			entry.credential = SessionCredential{AccessToken: bearer, ExpiresAt: now.Add(time.Minute), Identity: SessionIdentity{
				SubjectID: "user:synthetic", AccountID: "fixture-account", ClientID: profile.ClientID, Audience: profile.Audience, ACR: "2",
			}}
		}
		row, err := describeSession(entry, 4)
		if err != nil {
			t.Fatal(err)
		}
		sealed, err := prior.seal(scope, row, entry)
		if err != nil {
			t.Fatal(err)
		}
		again, err := prior.seal(scope, row, entry)
		if err != nil || bytes.Equal(sealed, again) {
			t.Fatal("sealing reused its nonce")
		}
		for _, plain := range []string{bearer, entry.id, entry.browserID, entry.oauthState, entry.oauthVerifier, entry.csrf, entry.request.Callback} {
			if plain != "" && bytes.Contains(sealed, []byte(plain)) {
				t.Fatal("sealed row contains plaintext login material")
			}
		}
		opened, err := current.open(scope, row, sealed)
		if err != nil || !reflect.DeepEqual(opened, entry) {
			t.Fatal("a replica using the rotated ring could not read the exact session")
		}
		counter := row
		counter.version++
		deadline := row
		deadline.expires = deadline.expires.Add(time.Microsecond)
		misindexed := row
		misindexed.oauth = sessionLookupDigest(sessionByOAuth, s256("other state"))
		for _, altered := range []sessionRow{counter, deadline, misindexed} {
			if _, err := current.open(scope, altered, sealed); !errors.Is(err, ErrSessionUnavailable) {
				t.Fatal("modified row metadata authenticated")
			}
		}
		if _, err := current.open(otherScope, row, sealed); !errors.Is(err, ErrSessionUnavailable) {
			t.Fatal("sealed session transferred between clients")
		}
		sealed[len(sealed)-1] ^= 1
		if _, err := current.open(scope, row, sealed); !errors.Is(err, ErrSessionUnavailable) {
			t.Fatal("modified ciphertext authenticated")
		}
	}
}

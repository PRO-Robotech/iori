// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package scopedplan

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

func TestScopedPlanMultiHandlerAuthenticatesPeerAndPhase(t *testing.T) {
	const projectionPeer = "spiffe://site.test/projection-plan-reader"
	layouts := make([]workloadobservation.PlanOpeningLayout, 5)
	for i := range layouts {
		before := uint16(3*i + 1)
		layouts[i] = workloadobservation.PlanOpeningLayout{Before: before, Material: before + 1, After: before + 2}
	}
	f := newPlanFixtureWithLayouts(t, layouts)
	guard := planTLSState(t, planPeer, fixtureKey(31))
	projection := planTLSState(t, projectionPeer, fixtureKey(32))
	variants := make([]HandlerVariant, len(layouts))
	for i, layout := range layouts {
		variants[i] = HandlerVariant{Layout: layout, CallerURI: projectionPeer, CallerKeySHA256: sha256.Sum256(projection.PeerCertificates[0].RawSubjectPublicKeyInfo)}
	}
	variants[0].CallerURI, variants[0].CallerKeySHA256 = planPeer, sha256.Sum256(guard.PeerCertificates[0].RawSubjectPublicKeyInfo)
	config := f.config
	config.Layout, config.CallerURI = workloadobservation.PlanOpeningLayout{}, ""
	h, err := NewMultiHandler(config, variants)
	if err != nil {
		t.Fatal(err)
	}
	for _, edit := range []func([]HandlerVariant){
		func(v []HandlerVariant) { v[0].CallerKeySHA256 = [sha256.Size]byte{} },
		func(v []HandlerVariant) { v[0].CallerKeySHA256 = v[1].CallerKeySHA256 },
		func(v []HandlerVariant) { v[1].CallerKeySHA256 = v[0].CallerKeySHA256 },
		func(v []HandlerVariant) { v[0].Layout = v[1].Layout },
	} {
		invalid := slices.Clone(variants)
		edit(invalid)
		if _, err := NewMultiHandler(config, invalid); err != ErrConfig {
			t.Fatalf("invalid multi-handler enrollment accepted: %v", err)
		}
	}
	opened, err := f.coordinator.BeginSigned(t.Context(), f.metadata, f.openingSigner)
	if err != nil {
		t.Fatal(err)
	}
	serve := func(p request, peer *tls.ConnectionState) *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, Path, bytes.NewReader(body))
		r.TLS = peer
		r.Header.Set("Content-Type", "application/json")
		f.calls = nil
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	guardPacket, projectionPacket := f.packet(opened, layouts[0]), f.packet(opened, layouts[1])
	mixed := projectionPacket
	mixed.Openings.After = f.packet(opened, layouts[2]).Openings.After
	for _, bad := range []struct {
		packet request
		peer   *tls.ConnectionState
	}{
		{guardPacket, projection},
		{projectionPacket, guard},
		{mixed, projection},
		{projectionPacket, planTLSState(t, projectionPeer, fixtureKey(33))},
	} {
		if w := serve(bad.packet, bad.peer); w.Code != http.StatusForbidden || len(f.calls) != 0 {
			t.Fatalf("unapproved caller or phase reached Plan reads: code=%d, calls=%v", w.Code, f.calls)
		}
	}
	for i, layout := range layouts {
		peer := projection
		if i == 0 {
			peer = guard
		}
		f.config.Layout = layout
		packet := f.packet(opened, layout)
		w := serve(packet, peer)
		wantCalls := []string{"before", "claim", "store", "material", "after"}
		if w.Code != http.StatusOK || !slices.Equal(f.calls, wantCalls) {
			t.Fatalf("phase %d: code=%d, calls=%v", i, w.Code, f.calls)
		}
		var reply response
		fixed, err := newPlanScope(f.config.Key, layout, f.config.OwnerURI, f.config.Proofs, f.config.Openings)
		if err != nil || !decodePacket(w.Body.Bytes(), &reply) {
			t.Fatal("fixed client could not decode multi-handler reply", err)
		}
		verified, err := fixed.verify(time.Now(), packet)
		if err != nil {
			t.Fatal(err)
		}
		result, err := checkedReadback(time.Now(), verified, reply)
		if err != nil || result == nil || len(result.Outcomes) != 3 || result.Outcomes[0].Claim.Step != layout.Before ||
			result.Outcomes[1].Claim.Step != layout.Material || result.Outcomes[2].Claim.Step != layout.After {
			t.Fatal("multi-handler reply did not bind the selected layout for the fixed client", err)
		}
	}
}

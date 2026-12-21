// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

func TestWorkloadCollectionRequestRequiresExactlyOneBoundOperation(t *testing.T) {
	d := *workloadFactFixture().Deployment
	digest := "sha256:" + strings.Repeat("a", 64)
	watch := &workloadContinuityQuery{From: "11", Through: "12"}
	drain := &workloadDrainQuery{Gate: "open", Command: "cmd-" + strings.Repeat("a", 64), TemplateSHA256: [32]byte{1}}
	for _, tc := range []struct {
		name string
		req  workloadCollectionRequest
		want bool
	}{
		{"candidate selection", workloadCollectionRequest{ServiceAccountUID: "sa-a", Candidates: true}, true},
		{"material comparison", workloadCollectionRequest{ServiceAccountUID: "sa-a", MaterialDigest: digest}, true},
		{"continuity watch", workloadCollectionRequest{ServiceAccountUID: "sa-a", Watch: watch}, true},
		{"drain", workloadCollectionRequest{Drain: drain}, true},
		{"no operation", workloadCollectionRequest{ServiceAccountUID: "sa-a"}, false},
		{"missing ServiceAccount UID", workloadCollectionRequest{Candidates: true}, false},
		{"ServiceAccount aliases Namespace", workloadCollectionRequest{ServiceAccountUID: kubeobserve.UID(d.NamespaceUID), Candidates: true}, false},
		{"ServiceAccount aliases Deployment", workloadCollectionRequest{ServiceAccountUID: kubeobserve.UID(d.DeploymentUID), Candidates: true}, false},
		{"material and candidates", workloadCollectionRequest{ServiceAccountUID: "sa-a", MaterialDigest: digest, Candidates: true}, false},
		{"candidates and watch", workloadCollectionRequest{ServiceAccountUID: "sa-a", Candidates: true, Watch: watch}, false},
		{"observe and watch", workloadCollectionRequest{ServiceAccountUID: "sa-a", Observe: &workloadCohortQuery{}, Watch: watch}, false},
		{"drain and watch", workloadCollectionRequest{Drain: drain, Watch: watch}, false},
		{"extra ServiceAccount on drain", workloadCollectionRequest{ServiceAccountUID: "sa-a", Drain: drain}, false},
		{"invalid command marker", workloadCollectionRequest{Drain: &workloadDrainQuery{
			Gate: "open", Command: "foreign/command", TemplateSHA256: [32]byte{1}}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if valid := tc.req.valid(d); valid != tc.want {
				t.Errorf("valid = %t, want %t", valid, tc.want)
			}
		})
	}

	for _, tc := range []struct {
		name          string
		from, through kubeobserve.ResourceVersion
	}{
		{"missing revision", "", "12"},
		{"zero revision", "0", "12"},
		{"equal revisions", "12", "12"},
		{"reversed revisions", "13", "12"},
		{"noncanonical revision", "11", "012"},
		{"signed revision", "+11", "12"},
		{"nondecimal revision", "11", "0xc"},
		{"overflow", "11", "18446744073709551616"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := workloadCollectionRequest{ServiceAccountUID: "sa-a", Watch: &workloadContinuityQuery{From: tc.from, Through: tc.through}}
			if r.valid(d) {
				t.Errorf("accepted WATCH revisions %q through %q", tc.from, tc.through)
			}
		})
	}
}

func TestWorkloadCollectionResultPreservesExplicitEmptyAndFalse(t *testing.T) {
	candidates := workloadCollectionRequest{ServiceAccountUID: "sa-a", Candidates: true}
	material := workloadCollectionRequest{ServiceAccountUID: "sa-a", MaterialDigest: "sha256:" + strings.Repeat("a", 64)}
	watch := workloadCollectionRequest{ServiceAccountUID: "sa-a", Watch: &workloadContinuityQuery{From: "11", Through: "12"}}
	mismatch := false
	empty := []kubeobserve.UID{}
	for _, tc := range []struct {
		name string
		req  workloadCollectionRequest
		out  workloadCollectionResult
		wire string
		want bool
	}{
		{"empty candidate list", candidates, workloadCollectionResult{Candidates: empty}, `{"Candidates":[]}`, true},
		{"missing candidate list", candidates, workloadCollectionResult{}, `{}`, false},
		{"one candidate", candidates, workloadCollectionResult{Candidates: []kubeobserve.UID{"pod-a"}}, "", true},
		{"missing UID", candidates, workloadCollectionResult{Candidates: []kubeobserve.UID{""}}, "", false},
		{"duplicate UID", candidates, workloadCollectionResult{Candidates: []kubeobserve.UID{"pod-a", "pod-a"}}, "", false},
		{"mixed candidate result", candidates, workloadCollectionResult{Candidates: empty, Confirmed: true}, "", false},
		{"material differs", material, workloadCollectionResult{MaterialMatches: &mismatch}, `{"MaterialMatches":false}`, true},
		{"missing comparison", material, workloadCollectionResult{}, `{}`, false},
		{"mixed material result", material, workloadCollectionResult{MaterialMatches: &mismatch, Candidates: empty}, "", false},
		{"watch confirmed", watch, workloadCollectionResult{Confirmed: true}, "", true},
		{"mixed watch result", watch, workloadCollectionResult{Confirmed: true, Candidates: empty}, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := workloadFactFixture()
			q.Collection = &tc.req
			raw, err := json.Marshal(tc.out)
			if err != nil || (tc.wire != "" && string(raw) != tc.wire) {
				t.Fatalf("result encoded as %s (%v), want %s", raw, err, tc.wire)
			}
			var decoded workloadCollectionResult
			if !decodeDatabaseOwnerPacket(raw, &decoded) || decoded.matches(q) != tc.want {
				t.Fatalf("decoded result %s matched = %t, want %t", raw, decoded.matches(q), tc.want)
			}
		})
	}
}

func TestWorkloadCollectionEnvelopeLifetime(t *testing.T) {
	now := time.Date(2026, time.December, 21, 8, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name  string
		req   workloadCollectionRequest
		limit time.Duration
	}{
		{"candidates", workloadCollectionRequest{ServiceAccountUID: "sa-a", Candidates: true}, 3 * time.Second},
		{"watch", workloadCollectionRequest{ServiceAccountUID: "sa-a", Watch: &workloadContinuityQuery{From: "11", Through: "12"}}, 8 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := workloadFactFixture()
			q.Collection, q.ExpiresAt = &tc.req, now.Add(tc.limit)
			if !q.valid(q.Scope, now) {
				t.Fatal("rejected request at the maximum allowed lifetime")
			}
			q.ExpiresAt = q.ExpiresAt.Add(time.Nanosecond)
			if q.valid(q.Scope, now) {
				t.Fatal("accepted a request above the maximum allowed lifetime")
			}
			q.ExpiresAt = now
			if q.valid(q.Scope, now) {
				t.Fatal("accepted a request at its expiry")
			}
		})
	}
}

func TestWorkloadCollectionPublicationBindsBodyAndNonce(t *testing.T) {
	now := time.Date(2026, time.December, 21, 8, 0, 0, 0, time.UTC)
	q := workloadFactFixture()
	q.ExpiresAt = now.Add(time.Second)
	drain := workloadDrainQuery{Gate: "open", Command: "cmd-" + strings.Repeat("a", 64), TemplateSHA256: [32]byte{1}}
	q.Collection = &workloadCollectionRequest{Drain: &drain}
	p := workloadFactPublication{RequestSHA256: q.digest(), Collection: &workloadCollectionResult{Confirmed: true}}
	if !q.valid(q.Scope, now) || !p.matches(q, now) || p.matches(q, q.ExpiresAt) {
		t.Fatal("bound drain confirmation did not respect its expiry")
	}
	otherNonce := q
	otherNonce.Nonce = "f4a97184-4806-4751-a227-cc2f1ad6cacf"
	otherMarker := q
	changedDrain := drain
	changedDrain.Command = "cmd-" + strings.Repeat("b", 64)
	otherMarker.Collection = &workloadCollectionRequest{Drain: &changedDrain}
	for _, changed := range []workloadFactRequest{otherNonce, otherMarker} {
		if !changed.valid(q.Scope, now) || p.matches(changed, now) {
			t.Fatal("a structurally valid change of nonce or command marker reused a prior confirmation")
		}
	}
	p.State = &workloadfence.ObjectState{}
	if p.matches(q, now) {
		t.Fatal("accepted physical state in a collection publication")
	}
}

func TestWorkloadObservationClientRejectsPreviousCollectionResponse(t *testing.T) {
	q := workloadFactFixture()
	drain := &workloadDrainQuery{Gate: "open", Command: "cmd-" + strings.Repeat("a", 64), TemplateSHA256: [32]byte{1}}
	collection := &workloadCollectionRequest{Drain: drain}
	var prior []byte
	client := &workloadObservationClient{scope: q.Scope, timeout: 2 * time.Second, post: func(_ context.Context, raw []byte) ([]byte, int, error) {
		if prior != nil {
			return prior, http.StatusOK, nil
		}
		var incoming workloadFactRequest
		if !decodeDatabaseOwnerPacket(raw, &incoming) {
			t.Fatal("request did not round-trip through the wire envelope")
		}
		var err error
		prior, err = json.Marshal(workloadFactPublication{RequestSHA256: incoming.digest(), Collection: &workloadCollectionResult{Confirmed: true}})
		return prior, http.StatusOK, err
	}}
	if got, err := client.read(t.Context(), q.Deployment, collection); err != nil || got.Collection == nil || !got.Collection.Confirmed {
		t.Fatalf("fresh confirmation = %+v, error = %v", got, err)
	}
	if got, err := client.read(t.Context(), q.Deployment, collection); !errors.Is(err, workloadfence.ErrUnavailable) || got != (workloadFactPublication{}) {
		t.Fatalf("replayed confirmation with fresh nonce = %+v, error = %v", got, err)
	}
	drain.Command = "cmd-" + strings.Repeat("b", 64)
	if got, err := client.read(t.Context(), q.Deployment, collection); !errors.Is(err, workloadfence.ErrUnavailable) || got != (workloadFactPublication{}) {
		t.Fatalf("replayed confirmation with changed command = %+v, error = %v", got, err)
	}
}

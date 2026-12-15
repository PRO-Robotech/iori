// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

func TestPublishInitialWALAdmission(t *testing.T) {
	const path = "/apis/iori.pro-robotech.io/v1alpha1/namespaces/prt-iori/waladmissions/iori-mvp"
	const oldVersion = "0-opaque"
	const newVersion = "next-opaque"
	const profileMarker = `"profile":"kind-single-node",`
	const ownership = `"labels":{"app.kubernetes.io/managed-by":"Helm"},"annotations":{"meta.helm.sh/release-name":"iori","meta.helm.sh/release-namespace":"prt-iori","helm.sh/resource-policy":"keep"}`
	const primaryUID = "cnpg-primary"
	const standbyUID = "cnpg-standby"
	const slot = "_cnpg_iori_postgres_2"
	intakeIdentity := strings.Repeat("a", 64)

	for _, tc := range []struct {
		name               string
		production         bool
		declaredProfile    string
		getOld, getNew     string
		replyOld, replyNew string
		status             int
		wantPuts           int32
		dropResponse       bool
		want               error
	}{
		{name: "kind opt-in", declaredProfile: profileMarker, wantPuts: 1},
		{name: "legacy production", production: true, wantPuts: 1},
		{name: "explicit production", production: true, declaredProfile: `"profile":"production",`, wantPuts: 1},
		{name: "stale resource version", declaredProfile: profileMarker, getOld: oldVersion, getNew: newVersion, want: ErrUnavailable},
		{name: "previously opened", declaredProfile: profileMarker, getOld: `"generation":1`, getNew: `"generation":2`, want: ErrUnavailable},
		{name: "replaced object", declaredProfile: profileMarker, getOld: walBootstrapUID, getNew: "66215ba7-6e1b-4e8f-82b6-a032bd00935c", want: ErrInvalidResponse},
		{name: "terminating object", declaredProfile: profileMarker, getOld: `"generation":1`, getNew: `"generation":1,"deletionTimestamp":"2026-12-15T00:01:03Z"`, want: ErrInvalidResponse},
		{name: "wrong profile", declaredProfile: profileMarker, getOld: profileMarker, want: ErrInvalidResponse},
		{name: "duplicate read resource version", declaredProfile: profileMarker, getOld: `"resourceVersion":"0-opaque"`, getNew: `"resourceVersion":"other","resourceVersion":"0-opaque"`, want: ErrInvalidResponse},
		{name: "conflict", declaredProfile: profileMarker, status: http.StatusConflict, wantPuts: 1, want: ErrUnavailable},
		{name: "redirect", declaredProfile: profileMarker, status: http.StatusTemporaryRedirect, wantPuts: 1, want: ErrUnavailable},
		{name: "lost response", declaredProfile: profileMarker, dropResponse: true, wantPuts: 1, want: ErrUnavailable},
		{name: "unchanged write resource version", declaredProfile: profileMarker, replyOld: newVersion, replyNew: oldVersion, wantPuts: 1, want: ErrInvalidResponse},
		{name: "unexpected generation", declaredProfile: profileMarker, replyOld: `"generation":2`, replyNew: `"generation":3`, wantPuts: 1, want: ErrInvalidResponse},
		{name: "unexpected channel", declaredProfile: profileMarker, replyOld: slot, replyNew: "_cnpg_other", wantPuts: 1, want: ErrInvalidResponse},
		{name: "replaced intake identity", declaredProfile: profileMarker, replyOld: intakeIdentity,
			replyNew: strings.Repeat("b", 64), wantPuts: 1, want: ErrInvalidResponse},
		{name: "duplicate write annotation", declaredProfile: profileMarker, replyOld: `"helm.sh/resource-policy":"keep"`, replyNew: `"helm.sh/resource-policy":"delete","helm.sh/resource-policy":"keep"`, wantPuts: 1, want: ErrInvalidResponse},
		{name: "changed helm ownership", declaredProfile: profileMarker, replyOld: `"meta.helm.sh/release-name":"iori"`, replyNew: `"meta.helm.sh/release-name":"other"`, wantPuts: 1, want: ErrInvalidResponse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profile := walauthority.ProfileKindSingleNode
			if tc.production {
				profile = walauthority.ProfileProduction
			}
			closed := fmt.Sprintf(`{"apiVersion":"iori.pro-robotech.io/v1alpha1","kind":"WALAdmission",
				"metadata":{"namespace":"prt-iori","name":"iori-mvp","uid":%q,"resourceVersion":%q,"generation":1,%s},
				"spec":{"version":1,"installationId":"iori-mvp",%s"generation":"0","active":false}}`, walBootstrapUID, oldVersion, ownership, tc.declaredProfile)
			if tc.getOld != "" {
				closed = strings.Replace(closed, tc.getOld, tc.getNew, 1)
			}
			var gets, puts atomic.Int32
			_, config := testReader(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.RequestURI() != path || r.Header.Get("Authorization") != "Bearer test-reader" ||
					r.Header.Get("Cache-Control") != "no-cache, no-store" {
					t.Errorf("unexpected Kubernetes request: %s %s", r.Method, r.URL.RequestURI())
					http.Error(w, "unexpected request", http.StatusBadRequest)
					return
				}
				switch r.Method {
				case http.MethodGet:
					gets.Add(1)
					writeJSON(w, closed)
				case http.MethodPut:
					if puts.Add(1) != 1 {
						t.Error("replayed PUT")
						http.Error(w, "unexpected retry", http.StatusBadRequest)
						return
					}
					raw, err := io.ReadAll(r.Body)
					if err != nil || r.Header.Get("Content-Type") != "application/json" {
						t.Errorf("invalid replacement request: %v", err)
					}
					for _, part := range []string{
						ownership, `"uid":"` + walBootstrapUID + `"`, `"resourceVersion":"` + oldVersion + `"`,
						`"generation":1`, `"generation":"1","active":true`, `"channel":"` + slot + `"`,
						fmt.Sprintf(`"remote":%t`, tc.production),
					} {
						if !strings.Contains(string(raw), part) {
							t.Errorf("replacement omitted %q", part)
						}
					}
					if tc.declaredProfile == "" && strings.Contains(string(raw), `"profile":`) ||
						tc.declaredProfile != "" && !strings.Contains(string(raw), tc.declaredProfile) {
						t.Error("replacement changed profile presence or value")
					}
					marker := `"genesisIntakeIdentity":"` + intakeIdentity + `"`
					if strings.Contains(string(raw), marker) != !tc.production {
						t.Error("replacement has the wrong genesis intake for its profile")
					}
					if tc.dropResponse {
						conn, _, err := http.NewResponseController(w).Hijack()
						if err != nil {
							t.Errorf("simulate uncertain response: %v", err)
							http.Error(w, "failed fixture", http.StatusInternalServerError)
							return
						}
						_ = conn.Close()
						return
					}
					if tc.status != 0 {
						w.Header().Set("Location", path)
						w.WriteHeader(tc.status)
						return
					}
					reply := strings.Replace(string(raw), oldVersion, newVersion, 1)
					reply = strings.Replace(reply, `"generation":1`, `"generation":2`, 1)
					if tc.replyOld != "" {
						reply = strings.Replace(reply, tc.replyOld, tc.replyNew, 1)
					}
					writeJSON(w, reply)
				default:
					t.Errorf("unexpected HTTP method %s", r.Method)
					http.Error(w, "unexpected request", http.StatusBadRequest)
				}
			}, nil)
			scope := WALAdmissionConfig{
				Origin: config.Origin, RootCAs: config.RootCAs, Credentials: config.Credentials, Timeout: config.Timeout,
				Namespace: "prt-iori", Name: "iori-mvp", InstallationID: "iori-mvp", UID: walBootstrapUID, Profile: profile,
			}
			expected := ClosedWALBootstrap{
				Namespace: scope.Namespace, Name: scope.Name, InstallationID: scope.InstallationID, UID: scope.UID, Profile: profile,
				ResourceVersion: oldVersion, Generation: "0",
			}
			candidate := walauthority.Admission{
				InstallationID: scope.InstallationID, Profile: profile, Generation: 1, Active: true,
				Primary: store.Primary{
					NodeName: "iori-postgres", SystemIdentifier: "111", Timeline: "00000001", ServerAddress: "10.244.0.10",
					SynchronousStandbyNames: `FIRST 1 ("iori-postgres-2")`, FSYNC: true, FullPageWrites: true,
				},
				PrimaryPeerIdentity: primaryUID,
				Standby: walauthority.StandbyAdmission{
					ApplicationName: "iori-postgres-2", Channel: slot, PeerIdentity: standbyUID, Remote: tc.production,
				},
			}
			if !tc.production {
				candidate.GenesisIntakeIdentity = intakeIdentity
			}
			version, err := PublishInitialWALAdmission(t.Context(), scope, expected, candidate)
			if got := gets.Load(); got != 1 || puts.Load() != tc.wantPuts {
				t.Fatalf("issued %d GET and %d PUT requests, want 1 GET and %d PUT", got, puts.Load(), tc.wantPuts)
			}
			wantVersion := ResourceVersion(newVersion)
			if tc.want != nil {
				wantVersion = ""
			}
			if !errors.Is(err, tc.want) || version != wantVersion {
				t.Fatalf("publication = %q, %v, want %q, %v", version, err, wantVersion, tc.want)
			}
		})
	}
}

func TestVerifyPublishedKindWALGenesis(t *testing.T) {
	intake := strings.Repeat("a", 64)
	const committed = "opened-opaque"
	const pinned = "closed-opaque"
	active := publishedKindWALFixture(committed, intake)
	for _, test := range []struct {
		name string
		body string
		want error
	}{
		{"confirmed", active, nil},
		{"different intake", strings.Replace(active, intake, strings.Repeat("b", 64), 1), ErrUnavailable},
		{"missing intake", strings.Replace(active, `"genesisIntakeIdentity":"`+intake+`",`, "", 1), ErrUnavailable},
		{"unchanged revision", strings.Replace(active, committed, pinned, 1), ErrUnavailable},
		{"later generation", strings.Replace(active, `"generation":2`, `"generation":3`, 1), ErrUnavailable},
		{"replacement UID", strings.Replace(active, walBootstrapUID, "66215ba7-6e1b-4e8f-82b6-a032bd00935c", 1), ErrInvalidResponse},
	} {
		t.Run(test.name, func(t *testing.T) {
			var reads atomic.Int32
			_, transport := testReader(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer test-reader" {
					t.Errorf("unexpected request: %s", r.Method)
					http.Error(w, "unexpected request", http.StatusBadRequest)
					return
				}
				reads.Add(1)
				writeJSON(w, test.body)
			}, nil)
			scope := WALAdmissionConfig{
				Origin: transport.Origin, RootCAs: transport.RootCAs, Credentials: transport.Credentials, Timeout: transport.Timeout,
				Namespace: "prt-iori", Name: "iori-mvp", InstallationID: "iori-mvp", UID: walBootstrapUID,
				Profile: walauthority.ProfileKindSingleNode,
			}
			expected := ClosedWALBootstrap{
				Namespace: scope.Namespace, Name: scope.Name, InstallationID: scope.InstallationID, UID: scope.UID,
				Profile: scope.Profile, ResourceVersion: pinned, Generation: "0",
			}
			version, err := VerifyPublishedKindWALGenesis(t.Context(), scope, expected, intake)
			wantVersion := ResourceVersion(committed)
			if test.want != nil {
				wantVersion = ""
			}
			if !errors.Is(err, test.want) || version != wantVersion || reads.Load() != 1 {
				t.Fatalf("read-back = %q, %v, %d requests; want %q, %v, one GET", version, err, reads.Load(), wantVersion, test.want)
			}
		})
	}
}

func publishedKindWALFixture(committed, intake string) string {
	return fmt.Sprintf(`{"apiVersion":"iori.pro-robotech.io/v1alpha1","kind":"WALAdmission",
		"metadata":{"namespace":"prt-iori","name":"iori-mvp","uid":%q,"resourceVersion":%q,"generation":2},
		"spec":{"version":1,"installationId":"iori-mvp","profile":"kind-single-node","generation":"1","active":true,
		"genesisIntakeIdentity":%q,
		"primary":{"nodeName":"iori-postgres","systemIdentifier":"111","timeline":"00000001",
		"serverAddress":"10.244.0.10","recovery":false,"synchronousStandbyNames":"FIRST 1 (\"iori-postgres-2\")",
		"fsync":true,"fullPageWrites":true},"primaryPeerIdentity":"cnpg-primary",
		"standby":{"applicationName":"iori-postgres-2","channel":"_cnpg_iori_postgres_2","peerIdentity":"cnpg-standby","remote":false}}}`,
		walBootstrapUID, committed, intake)
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/walauthority"
)

const walBootstrapUID = "08f9940b-b94c-416d-9086-936640a868cf"

func TestVerifyInitialClosedWALAdmission(t *testing.T) {
	const path = "/apis/iori.pro-robotech.io/v1alpha1/namespaces/prt-iori/waladmissions/iori-mvp"
	const closedSpec = `{"version":1,"installationId":"iori-mvp","generation":"0","active":false}`
	const openSpec = `{"version":1,"installationId":"iori-mvp","generation":"1","active":true,
		"primary":{"nodeName":"iori-postgres","systemIdentifier":"111","timeline":"00000001","serverAddress":"10.244.0.10","recovery":false,
			"synchronousStandbyNames":"FIRST 1 (\"iori-postgres-2\")","fsync":true,"fullPageWrites":true},
		"primaryPeerIdentity":"cnpg-primary","standby":{"applicationName":"iori-postgres-2","channel":"_cnpg_iori_postgres_2","peerIdentity":"cnpg-standby","remote":true}}`
	closed := fmt.Sprintf(`{"apiVersion":"iori.pro-robotech.io/v1alpha1","kind":"WALAdmission",
		"metadata":{"namespace":"prt-iori","name":"iori-mvp","uid":%q,"resourceVersion":"latest-revision","generation":1},"spec":%s}`,
		walBootstrapUID, closedSpec)
	for _, test := range []struct {
		name, from, to string
		expectedUID    string
		profile        walauthority.Profile
		code, reads    int
		want           error
	}{
		{name: "new closed", reads: 1},
		{name: "kind rejected by default", from: `"active":false`, to: `"active":false,"profile":"kind-single-node"`, reads: 1, want: ErrInvalidResponse},
		{name: "kind closed record", from: `"active":false`, to: `"active":false,"profile":"kind-single-node"`, profile: walauthority.ProfileKindSingleNode, reads: 1},
		{name: "kind reader rejects legacy closed record", profile: walauthority.ProfileKindSingleNode, reads: 1, want: ErrInvalidResponse},
		{name: "matching pin", expectedUID: walBootstrapUID, reads: 1},
		{name: "not created yet", code: http.StatusNotFound, reads: 2},
		{name: "wrong uid", expectedUID: "66215ba7-6e1b-4e8f-82b6-a032bd00935c", reads: 1, want: ErrInvalidResponse},
		{name: "wrong installation", from: `"installationId":"iori-mvp"`, to: `"installationId":"other"`, reads: 1, want: ErrInvalidResponse},
		{name: "previously opened", from: `"generation":"0"`, to: `"generation":"2"`, reads: 1, want: ErrInvalidResponse},
		{name: "modified initial record", from: `"generation":1`, to: `"generation":2`, reads: 1, want: ErrInvalidResponse},
		{name: "already open", from: closedSpec, to: openSpec, reads: 1, want: ErrInvalidResponse},
		{name: "unexpected active coordinates", from: `"active":false`, to: `"active":false,"standby":{}`, reads: 1, want: ErrInvalidResponse},
		{name: "terminating", from: `"generation":1`, to: `"generation":1,"deletionTimestamp":"2026-12-15T00:01:03Z"`, reads: 1, want: ErrInvalidResponse},
		{name: "noncurrent resource version", from: `"latest-revision"`, to: `"0"`, reads: 1, want: ErrInvalidResponse},
		{name: "ambiguous active field", from: `"active":false`, to: `"active":false,"active":true`, reads: 1, want: ErrInvalidResponse},
		{name: "forbidden", code: http.StatusForbidden, reads: 1, want: ErrUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			body := closed
			if test.from != "" {
				if !strings.Contains(body, test.from) {
					t.Fatal("test mutation did not match the fixture")
				}
				body = strings.Replace(body, test.from, test.to, 1)
			}
			var reads atomic.Int32
			_, config := testReader(t, func(w http.ResponseWriter, r *http.Request) {
				count := reads.Add(1)
				if r.Method != http.MethodGet || r.URL.RequestURI() != path || r.Header.Get("Authorization") != "Bearer test-reader" ||
					r.Header.Get("Cache-Control") != "no-cache, no-store" {
					t.Errorf("unexpected bootstrap request: %s %s", r.Method, r.URL.RequestURI())
					http.Error(w, "unexpected request", http.StatusBadRequest)
					return
				}
				if test.code != 0 && count == 1 {
					http.Error(w, http.StatusText(test.code), test.code)
					return
				}
				writeJSON(w, body)
			}, nil)
			receipt, err := VerifyInitialClosedWALAdmission(t.Context(), WALAdmissionConfig{
				Origin: config.Origin, RootCAs: config.RootCAs, Credentials: config.Credentials, Timeout: 2 * time.Second,
				Namespace: "prt-iori", Name: "iori-mvp", InstallationID: "iori-mvp", UID: test.expectedUID, Profile: test.profile,
			})
			if !errors.Is(err, test.want) || int(reads.Load()) != test.reads {
				t.Fatalf("got %d reads and %v, want %d reads and %v", reads.Load(), err, test.reads, test.want)
			}
			if err == nil && (receipt.UID != walBootstrapUID || receipt.Profile != test.profile || receipt.Generation != "0" || receipt.Active || receipt.ResourceVersion != "latest-revision") {
				t.Fatalf("unexpected closed receipt: %+v", receipt)
			}
			if err != nil && receipt != (ClosedWALBootstrap{}) {
				t.Fatalf("unexpected receipt after refusal: %+v", receipt)
			}
		})
	}
}

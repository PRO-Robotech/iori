// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/walauthority"
)

func TestWALAdmissionReader(t *testing.T) {
	const uid = "08f9940b-b94c-416d-9086-936640a868cf"
	for _, test := range []struct {
		name       string
		uid        string
		generation string
		want       error
	}{
		{"current", uid, "6", nil},
		{"recreated", "66215ba7-6e1b-4e8f-82b6-a032bd00935c", "6", ErrInvalidResponse},
		{"missing generation", uid, "0", ErrInvalidResponse},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, config := testReader(t, func(w http.ResponseWriter, request *http.Request) {
				if request.Method != http.MethodGet || request.URL.RequestURI() != "/apis/iori.pro-robotech.io/v1alpha1/namespaces/iory-system/waladmissions/iori-mvp" ||
					request.Header.Get("Authorization") != "Bearer test-reader" {
					t.Errorf("unexpected admission request: %s %s", request.Method, request.URL.RequestURI())
					http.Error(w, "invalid request", http.StatusBadRequest)
					return
				}
				writeJSON(w, fmt.Sprintf(`{"apiVersion":"iori.pro-robotech.io/v1alpha1","kind":"WALAdmission",
					"metadata":{"namespace":"iory-system","name":"iori-mvp","uid":%q,"resourceVersion":"opaque-token","generation":%s},
					"spec":{"version":1,"installationId":"iori-mvp","generation":"0","active":false}}`, test.uid, test.generation))
			}, nil)
			reader, err := NewWALAdmissionReader(WALAdmissionConfig{
				Origin: config.Origin, RootCAs: config.RootCAs, Credentials: config.Credentials, Timeout: config.Timeout,
				Namespace: "iory-system", Name: "iori-mvp", UID: uid, InstallationID: "iori-mvp",
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = reader.Close() })
			admission, err := reader.CurrentAdmission(context.Background(), "iori-mvp")
			if !errors.Is(err, test.want) {
				t.Fatalf("CurrentAdmission error = %v, want %v", err, test.want)
			}
			if err == nil && (admission.Revision != 6 || admission.Active || admission.Generation != 0) {
				t.Fatalf("unexpected admission: %+v", admission)
			}
		})
	}
}

func TestWALAdmissionReaderProfile(t *testing.T) {
	const uid = "08f9940b-b94c-416d-9086-936640a868cf"
	const remoteSpec = `{"version":1,"installationId":"iori-mvp","generation":"1","active":true,
		"primary":{"nodeName":"iori-postgres","systemIdentifier":"111","timeline":"00000001","serverAddress":"10.244.0.10","recovery":false,
			"synchronousStandbyNames":"FIRST 1 (\"iori-postgres-2\")","fsync":true,"fullPageWrites":true},
		"primaryPeerIdentity":"cnpg-primary","standby":{"applicationName":"iori-postgres-2","channel":"_cnpg_iori_postgres_2","peerIdentity":"cnpg-standby","remote":true}}`
	localSpec := strings.Replace(remoteSpec, `"remote":true`, `"remote":false`, 1)
	kindSpec := `{"profile":"kind-single-node",` + localSpec[1:]
	for _, test := range []struct {
		name     string
		expected walauthority.Profile
		spec     string
		accepted bool
	}{
		{"legacy remote", "", remoteSpec, true},
		{"explicit production", walauthority.ProfileProduction, `{"profile":"production",` + remoteSpec[1:], true},
		{"local without declared profile", "", localSpec, false},
		{"explicit kind rejected by default", "", kindSpec, false},
		{"explicit kind rejected in production", walauthority.ProfileProduction, kindSpec, false},
		{"kind accepted with both opt-ins", walauthority.ProfileKindSingleNode, kindSpec, true},
		{"kind remote rejected", walauthority.ProfileKindSingleNode, `{"profile":"kind-single-node",` + remoteSpec[1:], false},
		{"remote record rejected by kind", walauthority.ProfileKindSingleNode, remoteSpec, false},
		{"empty declared profile", "", `{"profile":"",` + remoteSpec[1:], false},
		{"unknown declared profile", "", `{"profile":"other",` + remoteSpec[1:], false},
		{"duplicate profile", walauthority.ProfileKindSingleNode, `{"profile":"production",` + kindSpec[1:], false},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, config := testReader(t, func(w http.ResponseWriter, _ *http.Request) {
				writeJSON(w, fmt.Sprintf(`{"apiVersion":"iori.pro-robotech.io/v1alpha1","kind":"WALAdmission",
					"metadata":{"namespace":"prt-iori","name":"iori-mvp","uid":%q,"resourceVersion":"opaque","generation":2},
					"spec":%s}`, uid, test.spec))
			}, nil)
			reader, err := NewWALAdmissionReader(WALAdmissionConfig{
				Origin: config.Origin, RootCAs: config.RootCAs, Credentials: config.Credentials, Timeout: config.Timeout,
				Namespace: "prt-iori", Name: "iori-mvp", UID: uid, InstallationID: "iori-mvp", Profile: test.expected,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = reader.Close() })
			admission, err := reader.CurrentAdmission(t.Context(), "iori-mvp")
			if !test.accepted {
				if !errors.Is(err, ErrInvalidResponse) || admission != (walauthority.Admission{}) {
					t.Fatalf("received disallowed admission %+v, %v", admission, err)
				}
				return
			}
			if err != nil || !admission.Active || !test.expected.Matches(admission.Profile) ||
				admission.Standby.Remote != (test.expected != walauthority.ProfileKindSingleNode) {
				t.Fatalf("received %+v, %v", admission, err)
			}
		})
	}
}

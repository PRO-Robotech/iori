// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"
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

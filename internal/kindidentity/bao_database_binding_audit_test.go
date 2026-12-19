// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
)

func TestConfigureDatabaseBindingAuditVerifiesBootstrapState(t *testing.T) {
	for _, drift := range []string{"", "sink", "header"} {
		t.Run("drift="+drift, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-Vault-Token") != "fixture-bootstrap" {
					t.Error("audit configuration used another identity")
				}
				headerPath := "/v1/" + dbordereffect.OpenBaoEffectAuditHeaderPath()
				var data map[string]any
				switch calls.Add(1) {
				case 1:
					var payload map[string]bool
					if r.Method != http.MethodPost || r.URL.RequestURI() != headerPath ||
						json.NewDecoder(r.Body).Decode(&payload) != nil || len(payload) != 1 || !payload["hmac"] {
						t.Error("bootstrap did not configure exactly the HMAC correlation header")
					}
					w.WriteHeader(http.StatusNoContent)
					return
				case 2:
					if r.Method != http.MethodGet || r.URL.RequestURI() != "/v1/sys/audit" {
						t.Error("bootstrap did not verify the configured file sink")
					}
					file := databaseBindingAuditFile
					if drift == "sink" {
						file = "/bao/data/foreign.log"
					}
					data = map[string]any{"mvp/": map[string]any{
						"type": "file", "path": "mvp/", "local": false, "options": map[string]string{
							"file_path": file, "mode": "0600", "log_raw": "false", "hmac_accessor": "true",
						},
					}}
				case 3:
					if r.Method != http.MethodGet || r.URL.RequestURI() != headerPath {
						t.Error("bootstrap did not read the configured HMAC setting")
					}
					data = map[string]any{strings.ToLower(dbordereffect.OpenBaoEffectRequestHeader): map[string]bool{"hmac": drift != "header"}}
				default:
					t.Error("bootstrap issued an additional audit request")
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
			}))
			defer server.Close()
			b := baoClient{origin: server.URL, http: server.Client()}
			err := b.configureDatabaseBindingAudit(t.Context(), "fixture-bootstrap")
			wantCalls := int32(3)
			if drift == "sink" {
				wantCalls = 2
			}
			if (err == nil) != (drift == "") || calls.Load() != wantCalls {
				t.Fatalf("audit setup got %v after %d requests", err, calls.Load())
			}
		})
	}
}

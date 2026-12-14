// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultpath

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/testopenbao"
	"github.com/PRO-Robotech/iori/internal/testworkload"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const (
	nativeWorkloadBearerEnv  = "IORI_TEST_NATIVE_OPENBAO_WORKLOAD_BEARER_FILE"
	nativeWorkloadProfileEnv = "IORI_TEST_NATIVE_OPENBAO_WORKLOAD_PROFILE_FILE"
	nativeInlineMode         = "native-workload-inline"
)

// TestNativeOpenBaoKanameWorkloadInline uses a separately issued probe bearer
// to exercise native inline authentication and a single exact KV ACL.
func TestNativeOpenBaoKanameWorkloadInline(t *testing.T) {
	bearerFile, enabled := os.LookupEnv(nativeWorkloadBearerEnv)
	if !enabled {
		t.Skip("requires the separately issued native Kaname workload probe bearer")
	}
	authority, identity, err := testworkload.ReadKaname(os.Getenv(testworkload.AuthorityEnv), os.Getenv(testworkload.IdentityEnv))
	if err != nil || os.Getenv("IORI_OPENBAO_NATIVE_BINARY") == "" {
		t.Fatal("native OpenBao requires an enrolled workload and the pinned server binary")
	}
	profile, err := testworkload.ReadOpenBaoProfile(os.Getenv(nativeWorkloadProfileEnv), authority, identity)
	if err != nil {
		t.Fatal("native OpenBao issuer trust differs from the enrolled workload")
	}
	ca, err := authority.ReadJWKSCA()
	if err != nil {
		t.Fatal("cannot read the pinned Kaname issuer CA")
	}
	bearer, err := trustedfile.Read(bearerFile, 16<<10, true)
	if err != nil || bytes.Count(bytes.TrimSpace(bearer), []byte(".")) != 2 {
		t.Fatal("cannot read the private native workload probe bearer")
	}
	defer clear(bearer)
	verifyNativeOpenBaoInline(t, testopenbao.Config{
		Issuer: identity.Issuer, Audience: identity.VaultAudience, ServiceAccountID: identity.ServiceAccountID,
		JWT: &testopenbao.JWTIssuerProfile{JWKSURL: profile.JWKSURL, JWKSCAPEM: string(ca),
			SigningAlgorithm: profile.SigningAlgorithm, RevisionDigest: profile.RevisionDigest},
		Target: nativeInlineTarget(authority.AccountID, authority.ProjectID, authority.ApplicationID),
	}, bytes.TrimSpace(bearer), nil)
}

func nativeInlineTarget(accountID, projectID, applicationID string) vaultkv.Target {
	return vaultkv.Target{AccountID: accountID, ProjectID: projectID, ApplicationID: applicationID,
		EnvironmentID: "ien-00000000000000001", Kind: vaultkv.KindConfig, ResourceID: "icf-00000000000000001", Version: 2}
}

func verifyNativeOpenBaoInline(t *testing.T, config testopenbao.Config, bearer, wrongAudience []byte) {
	t.Helper()
	var kv vaultkv.Client
	path, err := kv.Path(config.Target)
	if err != nil {
		t.Fatal("invalid canonical native workload value path")
	}
	config.KVMount = "iori"
	config.DataPath = config.KVMount + "/data/" + path
	config.Data = map[string]string{"mode": nativeInlineMode}
	bao := testopenbao.Open(t, config)
	policy, err := json.Marshal(map[string]any{"path": map[string]any{
		config.DataPath: map[string][]string{"capabilities": {"read"}},
	}})
	if err != nil {
		t.Fatal("cannot encode the isolated workload ACL")
	}
	bao.InstallPolicy("native-inline-workload", string(policy))
	inline := OpenBaoInline{AuthMount: bao.Profile.AuthMount, Role: bao.Profile.Role}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: bao.Roots(), MinVersion: tls.VersionTLS13}}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	read := func(path string, credential []byte, want int) []byte {
		t.Helper()
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, bao.Endpoint.Origin+"/v1/"+path, nil)
		if err != nil {
			t.Fatal("cannot construct the exact inline workload request")
		}
		if len(credential) > 0 {
			inline.setHeaders(request.Header, credential)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("native inline workload request failed")
		}
		defer response.Body.Close()
		if response.StatusCode != want {
			t.Fatalf("native inline workload request returned HTTP %d, want %d", response.StatusCode, want)
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, (64<<10)+1))
		if err != nil || len(body) > 64<<10 {
			t.Fatal("cannot read the bounded native inline workload response")
		}
		return body
	}
	exact := config.DataPath + "?version=1"
	read(exact, nil, http.StatusForbidden)
	if len(wrongAudience) > 0 {
		read(exact, wrongAudience, http.StatusBadRequest)
	}
	var value struct {
		Auth          *json.RawMessage `json:"auth"`
		LeaseID       string           `json:"lease_id"`
		LeaseDuration int              `json:"lease_duration"`
		Renewable     bool             `json:"renewable"`
		Data          struct {
			Data     map[string]string `json:"data"`
			Metadata struct {
				Version int `json:"version"`
			} `json:"metadata"`
		} `json:"data"`
	}
	if err := json.Unmarshal(read(exact, bearer, http.StatusOK), &value); err != nil ||
		value.Auth != nil || value.LeaseID != "" || value.LeaseDuration != 0 || value.Renewable ||
		value.Data.Metadata.Version != 1 || len(value.Data.Data) != 1 || value.Data.Data["mode"] != nativeInlineMode {
		t.Fatal("native inline workload read did not return only the selected version and key")
	}
	read(config.DataPath+"?version=2", bearer, http.StatusNotFound)
	read(config.KVMount+"/metadata/"+path, bearer, http.StatusForbidden)
	t.Log("native OpenBao confirmed exact protected workload read and metadata denial")
}

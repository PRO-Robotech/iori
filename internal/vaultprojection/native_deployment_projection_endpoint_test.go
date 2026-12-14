// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/testopenbao"
	"github.com/PRO-Robotech/iori/internal/testworkload"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

const nativeDeploymentProjectionHandoffEnv = "IORI_D6_NATIVE_PROJECTION_HANDOFF_DIR"

// TestNativeDeploymentProjectionEndpoint provisions the live profile after
// Kaname workload enrollment and preserves one OpenBao and PostgreSQL
// projection instance until its private stop marker arrives.
func TestNativeDeploymentProjectionEndpoint(t *testing.T) {
	handoff := os.Getenv(nativeDeploymentProjectionHandoffEnv)
	if handoff == "" {
		t.Skip("requires the native workload enrollment handoff directory")
	}
	validateNativeProjectionHandoff(t, handoff)
	authority, identity, err := testworkload.ReadKaname(filepath.Join(handoff, "kaname-authority.json"), filepath.Join(handoff, "workload-identity.json"))
	if err != nil || identity.VaultAudience != nativeDeploymentVaultAudience {
		t.Fatal("native Deployment projection requires the enrolled Kaname workload for the exact Vault audience")
	}
	profile, err := testworkload.ReadOpenBaoProfile(filepath.Join(handoff, "openbao-jwt-profile.json"), authority, identity)
	if err != nil {
		t.Fatal("native Deployment projection requires the workload's exact OpenBao profile pins")
	}
	issuerCA, err := authority.ReadJWKSCA()
	if err != nil {
		t.Fatal("cannot read the pinned native Kaname JWKS CA")
	}
	fixture := openNativeDeploymentProjection(t, testopenbao.Config{
		Issuer: identity.Issuer, Audience: identity.VaultAudience, ServiceAccountID: identity.ServiceAccountID,
		Target: nativeDeploymentConfigTarget(authority.AccountID, authority.ProjectID, authority.ApplicationID),
		JWT: &testopenbao.JWTIssuerProfile{
			JWKSURL: profile.JWKSURL, JWKSCAPEM: string(issuerCA),
			SigningAlgorithm: profile.SigningAlgorithm, RevisionDigest: profile.RevisionDigest,
		},
	})
	publishNativeProjectionHandoff(t, handoff, fixture)
	t.Log("native OpenBao projection ready with physical PostgreSQL and controlled WAL confirmation")
	waitNativeProjectionStop(t, filepath.Join(handoff, "projection-stop"))
	fixture.verifyCurrent(t)
	t.Logf("verified the same OpenBao cluster and PostgreSQL projection revision %d at shutdown", fixture.measured.Number)
}

func validateNativeProjectionHandoff(t *testing.T, path string) {
	t.Helper()
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		t.Fatal("native projection handoff directory must be canonical and absolute")
	}
	folder, err := trustedfile.OpenDirectory(path)
	if err != nil {
		t.Fatal("cannot open the native projection handoff directory")
	}
	defer folder.Close()
	info, err := folder.Stat()
	if err != nil || info.Mode().Perm() != 0700 {
		t.Fatal("native projection handoff directory must have mode 0700")
	}
	for _, name := range []string{"projection-pin.json", "projection-ca.pem", "projection-ready", "projection-stop"} {
		if _, err := os.Lstat(filepath.Join(path, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("native projection handoff requires fresh output and lifecycle files")
		}
	}
}

func publishNativeProjectionHandoff(t *testing.T, path string, fixture nativeDeploymentProjection) {
	t.Helper()
	pin, err := json.Marshal(struct {
		Origin        string `json:"origin"`
		ProfileDigest string `json:"profileDigest"`
		ACLDigest     string `json:"aclDigest"`
	}{fixture.bao.Endpoint.Origin, fixture.bao.ProfileDigest, fixture.measured.Digest})
	if err != nil {
		t.Fatal("cannot encode the native workload projection pin")
	}
	ca, err := trustedfile.Read(fixture.bao.CAFile, 64<<10, false)
	if err != nil || len(ca) == 0 {
		t.Fatal("cannot read the native OpenBao public CA")
	}
	caPath := filepath.Join(path, "projection-ca.pem")
	if trustedfile.WritePrivate(caPath, ca) != nil || os.Chmod(caPath, 0644) != nil {
		t.Fatal("cannot publish the native OpenBao public CA")
	}
	if trustedfile.WritePrivate(filepath.Join(path, "projection-pin.json"), pin) != nil ||
		trustedfile.WritePrivate(filepath.Join(path, "projection-ready"), []byte("ready\n")) != nil {
		t.Fatal("cannot publish the native workload projection pin and readiness marker")
	}
}

func waitNativeProjectionStop(t *testing.T, path string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Minute)
	defer cancel()
	poll := time.NewTicker(50 * time.Millisecond)
	defer poll.Stop()
	for {
		_, err := os.Lstat(path)
		if err == nil {
			marker, err := trustedfile.Read(path, 5, true)
			if err != nil || string(marker) != "stop\n" || ctx.Err() != nil {
				t.Fatal("invalid native projection stop marker")
			}
			return
		}
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatal("cannot check the native projection stop marker")
		}
		select {
		case <-poll.C:
		case <-ctx.Done():
			t.Fatal("native projection timed out waiting for its stop marker")
		}
	}
}

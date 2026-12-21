//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
)

type proofRevisionJournal struct {
	vaultprojection.AppliedJournal
	current vaultprojection.ProofCheck
}

func (j proofRevisionJournal) ReadApplied(_ context.Context, key vaultprojection.ProjectionKey) (vaultprojection.Revision, error) {
	if key != j.current.Key {
		return vaultprojection.Revision{}, vaultprojection.ErrProjectionUnavailable
	}
	return j.current.Before, nil
}

func TestStaticVaultProofClientUsesOnlyItsDeploymentCredential(t *testing.T) {
	q, app, selection, _ := proofFixture(true)
	dir := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, dir)
	stock := effectTestCertificate(t, dir, ca, caKey, "proxy", apiruntime.WorkloadObservationCaller, x509.ExtKeyUsageClientAuth, 4819)
	guard := effectTestCertificate(t, dir, ca, caKey, "guard", apiruntime.ScopedVaultProofCaller, x509.ExtKeyUsageClientAuth, 4820)
	deployment := effectTestCertificate(t, dir, ca, caKey, "deployment", apiruntime.DeploymentVaultProofCaller, x509.ExtKeyUsageClientAuth, 4821)
	for _, scoped := range []bool{true, false} {
		caller, client, other := apiruntime.ScopedVaultProofCaller, guard, deployment
		if !scoped {
			caller, client, other = apiruntime.DeploymentVaultProofCaller, deployment, guard
		}
		t.Run(caller, func(t *testing.T) {
			profile := func() vaultProjectionOwnerConfig {
				authority := ReadOwner{Origin: cnpgKindWriterFenceOrigin, PeerURI: cnpgKindWriterFenceServer, TLS: client}
				p := &projectionOwnerProof{ControllerObservation: true, ControllerAuthority: &authority}
				if scoped {
					p.ScopedObservation = &scopedVaultProjectionOwner{}
				} else {
					p.ProjectionMetadata = &vaultProjectionMetadataOwner{}
				}
				w := projectionWorkloadSlot{ClusterID: kindDeliveryCluster, TargetID: "initial-workload", ComponentID: "web",
					AccountID: app.AccountID, ProjectID: app.ProjectID, ApplicationID: app.ApplicationID,
					EnvironmentID: "ien-00000000000000000", ServiceAccountID: selection.row.ServiceAccountID,
					ClientID: q.ClientID, NamespaceUID: "ns-1", ServiceAccountUID: "sa-1",
					Deployment: &projectionWorkloadDeployment{}, FederationAudience: "https://kaname.example",
					VaultAudience: databaseOpenBaoOrigin + "/workload"}
				return vaultProjectionOwnerConfig{Version: 1, InstallationID: q.Key.InstallationID, Timeout: Duration(time.Second),
					Vault: projectionOwnerVault{Origin: databaseOpenBaoOrigin, KVMount: "iori-kv", ProfileDigest: q.Key.ProfileDigest,
						OpenBao: &vaultprojection.OpenBaoJWTProfile{Issuer: w.FederationAudience}},
					Proof: p, Runtime: &ReadOwner{}, Workloads: []projectionWorkloadSlot{w}}
			}
			c := profile()
			if err := c.loadControllerProofAudience(); err != nil {
				t.Fatal(err)
			}
			if len(c.Vault.workloadClients) != 1 || c.Vault.workloadClients[q.Key.SubjectID] != q.ClientID || c.projectionConfig().HumanPolicies {
				t.Fatal("proof reader did not select exactly the installed workload")
			}
			if _, err := c.openNative(); !errors.Is(err, vaultprojection.ErrProjectionUnavailable) {
				t.Fatal("static listener obtained an OpenBao client")
			}
			journal := proofRevisionJournal{current: q}
			if _, err := c.openProofReader(journal, nil); err == nil {
				t.Fatal("accepted a listener without identity separation")
			}
			var checked [][sha256.Size]byte
			c.checkControllerProofIdentity = func(leaf *x509.Certificate) error {
				checked = append(checked, sha256.Sum256(leaf.RawSubjectPublicKeyInfo))
				if len(checked) > 1 {
					return errors.New("retired identity")
				}
				return nil
			}
			for _, invalid := range []MTLS{other, stock} {
				c.Proof.ControllerAuthority.TLS = invalid
				if _, err := c.openProofReader(journal, nil); err == nil {
					t.Fatal("wrong client certificate allowed")
				}
			}
			c.Proof.ControllerAuthority.TLS = client
			if _, err := c.openProofReader(journal, app); err == nil {
				t.Fatal("caller-supplied application replaced a static selection")
			}
			reader, err := c.openProofReader(journal, nil)
			if err != nil || len(checked) != 1 {
				t.Fatalf("valid projection client rejected: %v", err)
			}
			if _, err := openPinnedObservationEndpoint(*c.Proof.ControllerAuthority, apiruntime.WorkloadObservationPath, 4096, 4096, caller, c.checkControllerProofIdentity); err == nil {
				t.Fatal("credential accepted on another endpoint")
			}
			rotated := effectTestCertificate(t, dir, ca, caKey, map[bool]string{true: "new-guard", false: "new-deployment"}[scoped], caller, x509.ExtKeyUsageClientAuth, 4822)
			for target, source := range map[string]string{client.CertificateFile: rotated.CertificateFile, client.KeyFile: rotated.KeyFile} {
				data, err := os.ReadFile(source)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(target, data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := reader.ReadVerified(t.Context(), q.Key, q.Required); err == nil || len(checked) != 2 || checked[0] == checked[1] {
				t.Fatalf("rotation was not checked before the request, identity checks %d, err %v", len(checked), err)
			}
			for name, change := range map[string]func(*vaultProjectionOwnerConfig){
				"entity": func(c *vaultProjectionOwnerConfig) {
					c.Vault.SubjectEntityIDs = map[string]string{q.Key.SubjectID: "legacy"}
				},
				"credential": func(c *vaultProjectionOwnerConfig) { c.Vault.MetadataTokenFile = "/unavailable" },
				"alias":      func(c *vaultProjectionOwnerConfig) { c.Workloads[0].NamespaceUID = c.Workloads[0].ServiceAccountUID },
				"crossed":    func(c *vaultProjectionOwnerConfig) { c.Workloads[0].ClientID = c.Workloads[0].ServiceAccountID },
				"audience":   func(c *vaultProjectionOwnerConfig) { c.Workloads[0].VaultAudience = "another" },
				"slot":       func(c *vaultProjectionOwnerConfig) { c.Workloads = append(c.Workloads, c.Workloads[0]) },
				"controller": func(c *vaultProjectionOwnerConfig) { c.Proof.ControllerAuthority.Origin = "https://example.test" },
				"job":        func(c *vaultProjectionOwnerConfig) { c.Workloads[0].Job = &projectionWorkloadJob{} },
				"mixed": func(c *vaultProjectionOwnerConfig) {
					c.Proof.ScopedObservation = &scopedVaultProjectionOwner{}
					c.Proof.ProjectionMetadata = &vaultProjectionMetadataOwner{}
				},
			} {
				invalid := profile()
				change(&invalid)
				if invalid.loadControllerProofAudience() == nil {
					t.Errorf("accepted %s", name)
				}
			}
		})
	}
}

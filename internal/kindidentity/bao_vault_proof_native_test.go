// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
)

func TestNativeOpenBaoVaultProof(t *testing.T) {
	offline, probes := offlineJWKSProxy(t)
	bao, root, ca := startNativeTLSBao(t, offline)
	ctx := t.Context()
	kanameCA := platformLoginTestCA(t)
	write := func(t *testing.T, path string, value any) {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := bao.call(t.Context(), http.MethodPost, path, root, raw, nil); err != nil {
			t.Fatal(err)
		}
	}

	jwt, err := platformJWTPlan(kanameCA)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := projectionPlan(jwt, unifiedKindPKIProfile)
	if err != nil {
		t.Fatal(err)
	}
	bearerFiles, credentials := nativeVaultProofKubernetesCredentials(t)
	reviewer := databaseEnrollmentFixtureJWT(t, "fixture.kubernetes")
	var reviews atomic.Int64
	kube := httptest.NewTLSServer(databaseDataProbeTokenReview(credentials, reviewer, &reviews))
	t.Cleanup(kube.Close)
	kubeCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: kube.Certificate().Raw})
	write(t, "sys/auth/"+FoundationAuthMount, map[string]string{"type": "kubernetes"})
	write(t, FoundationKubernetesConfigPath, map[string]any{
		"kubernetes_host": kube.URL, "kubernetes_ca_cert": string(kubeCA),
		"token_reviewer_jwt": reviewer, "disable_local_ca_jwt": true, "disable_iss_validation": true,
	})
	if err := bao.configure(ctx, plan, root); err != nil {
		t.Fatal(err)
	}
	if got := probes.Load(); got < 2 {
		t.Fatalf("expected both unavailable JWKS probes on loopback, got %d", got)
	}
	humanRole, err := platformHumanRole(readbackClient)
	if err != nil {
		t.Fatal(err)
	}
	write(t, platformHumanRolePath, humanRole)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, bao.origin+"/v1/sys/health", nil)
	if err != nil {
		t.Fatal(err)
	}
	health, err := bao.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	health.Body.Close()
	if health.StatusCode != http.StatusOK || health.TLS == nil || len(health.TLS.PeerCertificates) == 0 {
		t.Fatal("OpenBao test serving certificate is unavailable")
	}
	serverSPKI := health.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo
	serverPin := sha256.Sum256(serverSPKI)
	humanRevision, publishedProfile, workloadRevision, _, err := platformLoginDigests(kanameCA)
	if err != nil {
		t.Fatal(err)
	}
	read := func(ctx context.Context, path string) (map[string]any, error) {
		return bao.readDatabaseEnrollmentRecord(ctx, root, path)
	}
	raw, err := verifiedProjectionProfile(ctx, read, publishedProfile, digest(serverSPKI), readbackClient)
	if err != nil {
		t.Fatal(err)
	}
	var receipt projectionReadback
	if err := json.Unmarshal(raw, &receipt); err != nil {
		t.Fatal(err)
	}

	const humanID = "usr0123456789abcdefg"
	write(t, "identity/entity/name/"+humanID, map[string]any{"disabled": false})
	humanEntity, err := read(ctx, "identity/entity/name/"+humanID)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := humanEntity["id"].(string)
	if !entityID.MatchString(id) {
		t.Fatal("invalid human fixture entity")
	}
	write(t, "identity/entity-alias", map[string]string{"name": humanID, "canonical_id": id, "mount_accessor": receipt.JWTMountAccessor})

	jwtConfig, err := platformLoginJWTConfig(kanameCA)
	if err != nil {
		t.Fatal(err)
	}
	baseRole := platformBaseJWTRole()
	ttl, err := time.ParseDuration(baseRole.TokenTTL)
	if err != nil {
		t.Fatal(err)
	}
	human := vaultprojection.OpenBaoJWTProfile{AuthMount: platformLoginHumanMount, MountAccessor: receipt.JWTMountAccessor,
		NamespaceID: "root", Role: platformLoginRole, Issuer: jwtConfig.BoundIssuer, JWKSURL: jwtConfig.JWKSURL,
		JWKSCAPEM: jwtConfig.JWKSCAPEM, RevisionDigest: humanRevision, Audiences: []string{baseRole.BoundAudiences},
		SupportedAlgorithms: []string{jwtConfig.SupportedAlgorithms}, TokenTTLSeconds: int(ttl / time.Second)}
	workload := human
	workload.AuthMount, workload.MountAccessor, workload.RevisionDigest = platformLoginWorkloadMount, receipt.JWTWorkloadMountAccessor, workloadRevision
	workload.Audiences = []string{platformWorkloadRole().BoundAudiences}
	human.HumanTokenPolicies = &vaultprojection.OpenBaoHumanTokenPolicies{InstallationID: receipt.InstallationID, ClientID: readbackClient}
	endpoint := vaultkv.Endpoint{Origin: bao.origin, KVMount: "iori-kv", AuthMode: vaultkv.AuthProtectedOAuth}
	profileDigest := vaultkv.OpenBaoProfileDigest(endpoint, human.AuthMount, human.Role, human.RevisionDigest)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		t.Fatal("invalid OpenBao test CA")
	}

	var workloadRole map[string]any
	if err := json.Unmarshal(jwt[len(jwt)-1].Data, &workloadRole); err != nil {
		t.Fatal(err)
	}
	var sessions vaultprojection.OpenBaoKubernetesSessions
	for _, tc := range []struct {
		name, subject, client, rolePath, version string
		role                                     map[string]any
	}{
		{"human", "user:" + humanID, "", platformHumanRolePath, "1", humanRole},
		{"workload", "service_account:sva0123456789abcdefg", "soc0123456789abcdefg", platformWorkloadRolePath, "2", workloadRole},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := vaultprojection.Config{InstallationID: receipt.InstallationID, Endpoint: endpoint, ProfileDigest: profileDigest, HumanPolicies: true}
			if tc.client != "" {
				config.WorkloadClients = map[string]string{tc.subject: tc.client}
			}
			newNative := func(stage string) *vaultprojection.VaultMetadataClient {
				t.Helper()
				role := func(purpose string) vaultprojection.OpenBaoKubernetesRole {
					binding := receipt.Workloads[stage][purpose]
					return vaultprojection.OpenBaoKubernetesRole{
						Role: binding.Role, Policy: binding.Policy, Audience: binding.Audience, TokenFile: bearerFiles[binding.Role],
						ServiceAccountName: binding.ServiceAccount, ServiceAccountNamespace: binding.Namespace,
					}
				}
				kubeAuth := vaultprojection.OpenBaoKubernetesAuth{
					AuthMount: receipt.AuthMount, ServerSPKISHA256: serverPin,
					Metadata: role("metadata"), ProfileRead: role("profileRead"),
					ReadProjectedToken: func(path string, _ int) ([]byte, error) { return os.ReadFile(path) },
				}
				var shared *vaultprojection.OpenBaoKubernetesSessions
				if stage == "proof" {
					shared = &sessions
				}
				client, err := vaultprojection.NewVaultMetadataClient(vaultprojection.VaultMetadataConfig{
					KubernetesSessions: shared,
					Endpoint:           endpoint, RootCAs: roots, Timeout: 3 * time.Second, InstallationID: config.InstallationID,
					ProfileDigest: profileDigest, OpenBao: &human, OpenBaoWorkload: &workload,
					WorkloadClients: config.WorkloadClients, KubernetesAuth: &kubeAuth,
				})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(client.Close)
				return client
			}

			writer := newNative("reconcile")
			key := vaultprojection.ProjectionKey{InstallationID: config.InstallationID, ProfileDigest: profileDigest, SubjectID: tc.subject}
			rule := vaultgrant.ACLProfile{Path: endpoint.KVMount + "/data/acc-a/proj/ien-00000000000000000/config/icf-00000000000000000/" + tc.version, Capability: "read"}
			fixture := &nativeVaultProofFixture{desired: vaultprojection.Desired{Key: key, HumanPolicy: tc.client == "",
				WorkloadClientID: tc.client, Rules: []vaultgrant.ACLProfile{rule}}}
			reconciler, err := vaultprojection.NewReconciler(config, fixture, writer, fixture)
			if err != nil {
				t.Fatal(err)
			}
			reconcile := func() vaultprojection.Revision {
				t.Helper()
				revision, err := reconciler.Reconcile(t.Context(), key)
				if err != nil {
					t.Fatal(err)
				}
				return revision
			}
			q := vaultprojection.ProofCheck{Key: key, ClientID: tc.client, Required: []vaultgrant.ACLProfile{rule}, Before: reconcile()}
			check := func(step string, want vaultprojection.ProofVerdict, wantErr error) {
				t.Helper()
				proof := newNative("proof")
				got, err := vaultprojection.CheckNativeProof(t.Context(), config, proof, q)
				proof.Close()
				if got != want || !errors.Is(err, wantErr) {
					t.Fatalf("%s returned %q, %v, want %q, %v", step, got, err, want, wantErr)
				}
			}
			check("installed profile and ACL", vaultprojection.ProofMatched, nil)
			changedRole := maps.Clone(tc.role)
			changedRole["bound_audiences"] = "https://changed.invalid"
			write(t, tc.rolePath, changedRole)
			check("changed JWT role audience", "", vaultprojection.ErrProjectionUnavailable)
			write(t, tc.rolePath, tc.role)
			check("restored JWT role", vaultprojection.ProofMatched, nil)

			fixture.desired.Rules = nil
			revoked := reconcile()
			check("revoked ACL with opening revision", vaultprojection.ProofNotReady, nil)
			q.Before = revoked
			check("revoked ACL with new revision", vaultprojection.ProofMissingCapability, nil)
		})
	}
}

func nativeVaultProofKubernetesCredentials(t *testing.T) (map[string]string, map[string]databaseDataProbeReviewCredential) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	now := time.Now()
	files := make(map[string]string)
	credentials := make(map[string]databaseDataProbeReviewCredential)
	for index, access := range projectionAccessors {
		binding := access.binding()
		actor := FoundationRole{Name: binding.Role, Namespace: binding.Namespace, ServiceAccount: binding.ServiceAccount}
		accountUID, podUID := kindPKITestID(100+index/2), kindPKITestID(200+index/2)
		jwt := databaseOfferFixtureJWT(t, key, now, actor, binding.Audience, func(claims map[string]any) {
			native := claims["kubernetes.io"].(map[string]any)
			native["serviceaccount"].(map[string]string)["uid"] = accountUID
			native["pod"] = map[string]string{"name": actor.ServiceAccount + "-fixture", "uid": podUID}
		})
		path := filepath.Join(directory, binding.Role)
		if err := os.WriteFile(path, []byte(jwt), 0600); err != nil {
			t.Fatal(err)
		}
		files[binding.Role] = path
		credentials[binding.Audience] = databaseDataProbeReviewCredential{jwt: jwt, role: actor, uid: accountUID}
	}
	return files, credentials
}

type nativeVaultProofFixture struct {
	desired  vaultprojection.Desired
	revision vaultprojection.Revision
}

func (f *nativeVaultProofFixture) ReadDesired(context.Context, vaultprojection.ProjectionKey) (vaultprojection.Desired, error) {
	return f.desired, nil
}

func (f *nativeVaultProofFixture) ReadApplied(context.Context, vaultprojection.ProjectionKey) (vaultprojection.Revision, error) {
	if f.revision.Number == 0 {
		return f.revision, vaultprojection.ErrProjectionNotReady
	}
	return f.revision, nil
}

func (f *nativeVaultProofFixture) Apply(ctx context.Context, _ vaultprojection.ProjectionKey, expected string, check func(context.Context) bool, apply func(context.Context) (string, error)) (vaultprojection.Revision, error) {
	if !check(ctx) {
		return vaultprojection.Revision{}, vaultprojection.ErrProjectionUnchanged
	}
	actual, err := apply(ctx)
	if err != nil {
		return vaultprojection.Revision{}, err
	}
	if actual != expected {
		return vaultprojection.Revision{}, vaultprojection.ErrProjectionNotReady
	}
	f.revision = vaultprojection.Revision{Number: f.revision.Number + 1, Digest: actual}
	return f.revision, nil
}

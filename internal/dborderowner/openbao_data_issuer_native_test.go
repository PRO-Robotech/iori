// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func TestOpenBaoDatabaseDataIssuerNativeOpenBao(t *testing.T) {
	fixture := startNativeDatabaseDataFixture(t)
	readerCfg, read := databaseDataReaderInputs(t, fixture.origin, fixture.roots)
	scope := Scope{InstallationID: read.Scope.InstallationID, Address: store.Address{AccountID: read.Scope.AccountID,
		ProjectID: read.Scope.ProjectID, ApplicationID: read.Scope.ApplicationID, EnvironmentID: read.Scope.EnvironmentID}}
	vault := read.Binding.Vault
	parent, child, _ := strings.Cut(vault.Namespace, "/")
	nsPath := "sys/namespaces/" + child
	mountPath := "sys/mounts/" + vault.KVMount
	authMountPath := "sys/mounts/auth/" + OpenBaoDatabaseDataAuthMount
	fixture.admin(http.MethodPost, "", "sys/namespaces/"+parent, map[string]string{})
	fixture.admin(http.MethodPost, parent, nsPath, map[string]any{
		"custom_metadata": map[string]string{"iori_database_generation": read.Binding.Enrollment.Generation},
	})
	fixture.admin(http.MethodPost, vault.Namespace, mountPath, map[string]any{"type": "kv", "options": map[string]string{"version": "2"}})
	fixture.admin(http.MethodPost, vault.Namespace, "sys/auth/"+OpenBaoDatabaseDataAuthMount, map[string]any{
		"type": "cert", "local": false, "config": map[string]any{"case_sensitive_alias": true, "token_type": "service",
			"default_lease_ttl": "5s", "max_lease_ttl": "5s"},
	})
	read.Binding.Enrollment.NamespaceID, _ = fixture.admin(http.MethodGet, parent, nsPath, nil)["id"].(string)
	read.Binding.Enrollment.MountAccessor, _ = fixture.admin(http.MethodGet, vault.Namespace, mountPath, nil)["accessor"].(string)
	refreshDatabaseDataFixtureDigest(t, &read)
	entry := OpenBaoDatabaseDataIssuerEnrollment{SourceID: read.Selector.SourceID, Enrollment: read.Binding.Enrollment, TokenTTL: 5 * time.Second}
	entry.AuthMountAccessor, _ = fixture.admin(http.MethodGet, vault.Namespace, authMountPath, nil)["accessor"].(string)
	role, err := OpenBaoDatabaseDataRoleName(entry.Enrollment.Generation, entry.SourceID)
	if err != nil {
		t.Fatal(err)
	}
	certificate := openBaoBindingCredentialTestCertificate(t, role, 871).Certificate
	leafDER := certificate.Certificate[0]
	entry.CertificateSHA256 = sha256.Sum256(leafDER)
	certPath := "auth/" + OpenBaoDatabaseDataAuthMount + "/certs/" + role
	policyPath := openBaoBindingPolicyReadPath + role
	fixture.admin(http.MethodPost, vault.Namespace, certPath, map[string]any{
		"display_name": role, "certificate": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})),
		"allowed_common_names": []string{role}, "token_policies": []string{role}, "token_type": "service",
		"token_no_default_policy": true, "token_num_uses": 1, "token_ttl": "5s", "token_max_ttl": "5s", "token_explicit_max_ttl": "5s",
	})
	fixture.admin(http.MethodPost, vault.Namespace, policyPath, map[string]any{
		"policy": fmt.Sprintf("path %q { capabilities = [\"read\"] }", read.Binding.Reference.Path), "cas": -1, "cas_required": true,
	})
	policy := fixture.admin(http.MethodGet, vault.Namespace, policyPath, nil)
	version, ok := openBaoBindingEnrollmentInt(policy["version"])
	if !ok {
		t.Fatal("native data policy version unavailable")
	}
	entry.PolicyVersion = version
	entityName := "identity/entity/name/" + role
	labels := map[string]string{"iori_database_generation": entry.Enrollment.Generation, "iori_database_role": role}
	fixture.admin(http.MethodPost, vault.Namespace, entityName, map[string]any{"metadata": labels, "disabled": false})
	entry.EntityID, _ = fixture.admin(http.MethodGet, vault.Namespace, entityName, nil)["id"].(string)
	alias := fixture.admin(http.MethodPost, vault.Namespace, "identity/entity-alias", map[string]string{
		"name": role, "canonical_id": entry.EntityID, "mount_accessor": entry.AuthMountAccessor,
	})
	entry.AliasID, _ = alias["id"].(string)
	fixture.admin(http.MethodPost, vault.Namespace, read.Binding.Reference.Path, map[string]any{
		"options": map[string]int{"cas": 0}, "data": map[string]string{"ca": string(fixture.ca), "dsn": databaseDataFixtureDSN},
	})

	probes := []struct{ namespace, path string }{
		{parent, nsPath}, {vault.Namespace, mountPath}, {vault.Namespace, authMountPath},
		{vault.Namespace, certPath}, {vault.Namespace, policyPath}, {vault.Namespace, "identity/entity/id/" + entry.EntityID},
	}
	policies := make(map[struct{ namespace, path string }]string, len(probes))
	for n, probe := range probes {
		name := fmt.Sprintf("fixture-data-probe-%d", n)
		fixture.admin(http.MethodPost, probe.namespace, "sys/policies/acl/"+name, map[string]string{
			"policy": fmt.Sprintf("path %q { capabilities = [\"read\", \"sudo\"] }", probe.path),
		})
		policies[probe] = name
	}
	resp, err := fixture.client.Get(fixture.origin + "/v1/sys/health")
	if err != nil || resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		t.Fatal("isolated OpenBao server key unavailable")
	}
	serverPin := sha256.Sum256(resp.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)
	_ = resp.Body.Close()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if !entry.valid(OpenBaoDatabaseDataAccess{Selector: read.Selector, Enrollment: read.Binding.Enrollment}) {
		t.Fatalf("native setup did not return an enrolled profile: auth mount=%t, entity len=%d (UUID=%t, namespace suffix=%t), alias len=%d (UUID=%t, namespace suffix=%t), namespace len=%d, policy=%d, ttl=%v",
			strings.HasPrefix(entry.AuthMountAccessor, "auth_cert_"), len(entry.EntityID), validOpenBaoBindingEntity(entry.EntityID),
			strings.HasSuffix(entry.EntityID, entry.Enrollment.NamespaceID), len(entry.AliasID), validOpenBaoBindingEntity(entry.AliasID),
			strings.HasSuffix(entry.AliasID, entry.Enrollment.NamespaceID), len(entry.Enrollment.NamespaceID), entry.PolicyVersion, entry.TokenTTL)
	}
	var probeCalls, registryCalls, certificateCalls, leaseCalls int
	var decline, disappear, changedEntity bool
	cfg := OpenBaoDatabaseDataIssuerConfig{Scope: scope, Vault: vault, VaultPathPrefix: strings.TrimSuffix(read.Binding.Reference.Path, "/"+entry.SourceID),
		PrimaryVaultNamespace: read.Scope.VaultNamespace, RootCAs: fixture.roots, ServerSPKISHA256: serverPin, Timeout: 3 * time.Second, LeasePublicKey: public,
		Authorize: func(_ context.Context, access OpenBaoDatabaseDataAccess) (OpenBaoDatabaseDataAuthorization, error) {
			if decline || access.Scope != read.Scope || access.Selector != read.Selector || access.ServiceAccountID != read.ServiceAccountID ||
				access.ClientID != read.ClientID || access.BindingDigest != read.BindingDigest {
				return OpenBaoDatabaseDataAuthorization{}, ErrDenied
			}
			now := time.Now()
			return OpenBaoDatabaseDataAuthorization{Access: access, MeasuredAt: now, ExpiresAt: now.Add(3 * time.Second)}, nil
		},
		ResolveEnrollment: func(context.Context, OpenBaoDatabaseDataAccess) (OpenBaoDatabaseDataIssuerEnrollment, error) {
			registryCalls++
			if disappear {
				return OpenBaoDatabaseDataIssuerEnrollment{}, ErrNotFound
			}
			return entry, nil
		},
		LoadCertificate: func(context.Context, OpenBaoDatabaseDataIssuerEnrollment) (tls.Certificate, error) {
			certificateCalls++
			return certificate, nil
		},
		ReadCredential: func(ctx context.Context, probe OpenBaoDatabaseDataProbe) (OpenBaoBindingEnrollmentCredential, error) {
			probeCalls++
			key := struct{ namespace, path string }{probe.Vault.Namespace, probe.Path}
			name, allowed := policies[key]
			if !allowed || probe.Pin.Enrollment != entry || probe.Pin.Role != role {
				return OpenBaoBindingEnrollmentCredential{}, ErrDenied
			}
			// This deliberately breaks the fixture's fence after login to
			// demonstrate that even an already minted token stays internal.
			if changedEntity && probeCalls == len(probes)+1 {
				fixture.admin(http.MethodPost, vault.Namespace, entityName, map[string]any{"metadata": labels, "disabled": true})
			}
			status, raw := fixture.request(ctx, http.MethodPost, probe.Vault.Namespace, "auth/token/create-orphan", fixture.root, map[string]any{
				"policies": []string{name}, "ttl": "10s", "no_default_policy": true, "num_uses": 1, "renewable": false,
			})
			defer clear(raw)
			reply := openBaoBindingEnrollmentObject(raw)
			auth, _ := reply["auth"].(map[string]any)
			token, _ := auth["client_token"].(string)
			if status != http.StatusOK || auth["num_uses"] != json.Number("1") || token == "" {
				t.Fatalf("independent observer credential issuance failed for fixture path %d: HTTP %d", probeCalls, status)
			}
			return OpenBaoBindingEnrollmentCredential{Vault: probe.Vault, Path: probe.Path, Token: token, ExpiresAt: time.Now().Add(5 * time.Second)}, nil
		},
		ReadLease: func(_ context.Context, request OpenBaoDatabaseDataFenceRequest) (OpenBaoDatabaseDataSignedFenceLease, error) {
			leaseCalls++
			now := time.Now().UTC()
			lease := OpenBaoDatabaseDataFenceLease{Request: request, IssuedAt: now, ValidUntil: now.Add(15 * time.Second)}
			body, err := OpenBaoDatabaseDataFenceProofBody(lease)
			if err != nil {
				return OpenBaoDatabaseDataSignedFenceLease{}, err
			}
			return OpenBaoDatabaseDataSignedFenceLease{Lease: lease, Signature: ed25519.Sign(private, body)}, nil
		},
	}
	localIssuer, err := NewOpenBaoDatabaseDataIssuer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	controller := cfg
	controller.Authorize, controller.ResolveEnrollment, controller.ReadLease = nil, nil, nil
	proxy := cfg
	proxy.LoadCertificate, proxy.ReadCredential = nil, nil
	proxy.ControllerLogin = func(ctx context.Context, access OpenBaoDatabaseDataAccess, _ OpenBaoDatabaseDataFencePin,
		fence func(context.Context, [32]byte) (OpenBaoDatabaseDataSignedFenceLease, error),
	) (OpenBaoDatabaseDataLoginResult, error) {
		var challenge [32]byte
		if _, err := rand.Read(challenge[:]); err != nil {
			return OpenBaoDatabaseDataLoginResult{}, err
		}
		signed, err := fence(ctx, challenge)
		if err != nil {
			return OpenBaoDatabaseDataLoginResult{}, err
		}
		return LoginOpenBaoDatabaseData(ctx, controller, access, signed)
	}
	delegatedIssuer, err := NewOpenBaoDatabaseDataIssuer(proxy)
	if err != nil {
		t.Fatal(err)
	}
	issuer := localIssuer
	var issued OpenBaoDatabaseDataCredential
	readerCfg.Issue = func(ctx context.Context, access OpenBaoDatabaseDataAccess) (OpenBaoDatabaseDataCredential, error) {
		var err error
		issued, err = issuer(ctx, access)
		return issued, err
	}
	readerCfg.Timeout = 3 * time.Second
	reader, err := NewOpenBaoDatabaseDataReader(readerCfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"independent denial", "retired registry entry", "local login", "delegated login", "disabled identity after login"} {
		t.Run(scenario, func(t *testing.T) {
			probeCalls, registryCalls, certificateCalls, leaseCalls = 0, 0, 0, 0
			decline = scenario == "independent denial"
			disappear = scenario == "retired registry entry"
			changedEntity = scenario == "disabled identity after login"
			if scenario != "local login" {
				issuer = delegatedIssuer
			} else {
				issuer = localIssuer
			}
			read.EvidenceExpiresAt = time.Now().Add(3 * time.Second)
			value, err := reader.Read(t.Context(), read)
			switch scenario {
			case "local login", "delegated login":
				if err != nil || value != databaseDataFixtureDSN || registryCalls != 2 || certificateCalls != 1 || probeCalls != 12 {
					t.Fatalf("issuer and reader failed: %v; registry=%d certificate=%d leases=%d probes=%d", err, registryCalls, certificateCalls, leaseCalls, probeCalls)
				}
				status, raw := fixture.request(t.Context(), http.MethodGet, vault.Namespace, read.Binding.Reference.Path+"?version=1", issued.Token, nil)
				clear(raw)
				if status != http.StatusForbidden || !time.Now().Before(issued.ExpiresAt) {
					t.Fatalf("data reader did not consume its one-use token: HTTP %d", status)
				}
			case "disabled identity after login":
				if certificateCalls != 1 || probeCalls != 12 {
					t.Fatalf("expected a second complete native proof: certificate=%d probes=%d", certificateCalls, probeCalls)
				}
			default:
				if certificateCalls != 0 || probeCalls != 0 || (decline && registryCalls != 0) || (disappear && registryCalls != 1) {
					t.Fatalf("issuance advanced after denial: registry=%d certificate=%d probes=%d", registryCalls, certificateCalls, probeCalls)
				}
			}
			if scenario != "local login" && scenario != "delegated login" && (value != "" || issued.Token != "" || !errors.Is(err, vaultkv.ErrUnavailable)) {
				t.Fatal("issuer released database material after unavailable authorization or enrollment")
			}
		})
	}
}

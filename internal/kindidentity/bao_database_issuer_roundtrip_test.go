// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

type databaseDataRoundTripProbes struct {
	parent, child, token string
	roles                map[string]string
	entityRole           string
}

func provisionDatabaseDataRoundTripProbes(t *testing.T, bao baoClient, root string, publication dborderowner.Publication, role string, kubernetes bool) databaseDataRoundTripProbes {
	t.Helper()
	parent, child, _ := strings.Cut(publication.Vault.Namespace, "/")
	probes := databaseDataRoundTripProbes{parent: parent + "/", child: child + "/", roles: make(map[string]string), entityRole: "fixture-data-probe-entity"}
	authMount := dborderowner.OpenBaoDatabaseDataAuthMount
	rolePath := "/certs/"
	if kubernetes {
		authMount, rolePath = dborderowner.OpenBaoDatabaseDataKubernetesMount, "/role/"
	}
	const issuerPolicy = "fixture-data-probe-issuer"
	var issuerACL strings.Builder
	// The fixture issuer can only mint the named one-use probe tokens. OpenBao
	// allocates the entity ID during reconciliation, so the fixture can install
	// that one policy once the receipt is available.
	paths := []string{
		"sys/namespaces/" + child,
		probes.child + "sys/mounts/" + publication.Vault.KVMount,
		probes.child + "sys/mounts/auth/" + authMount,
		probes.child + "auth/" + authMount + rolePath + role,
		probes.child + "sys/policies/acl/" + role,
	}
	if kubernetes {
		paths = append(paths, probes.child+"auth/"+authMount+"/config")
	}
	names := []string{probes.entityRole}
	for i, path := range paths {
		name := fmt.Sprintf("fixture-data-probe-%d", i)
		probes.roles[path] = name
		probes.writePolicy(t, bao, root, name, path)
		names = append(names, name)
	}
	for _, name := range names {
		writeDatabaseDataProbeFixture(t, bao, root, probes.parent+"auth/token/roles/"+name, map[string]any{
			"allowed_policies": []string{name}, "disallowed_policies": []string{"default"}, "orphan": true,
			"renewable": false, "token_type": "service", "token_explicit_max_ttl": "5s", "token_num_uses": 1, "token_no_default_policy": true,
		}, nil)
		fmt.Fprintf(&issuerACL, "path %q { capabilities = [\"update\"] }\n", "auth/token/create/"+name)
	}
	fmt.Fprintf(&issuerACL, "path %q { capabilities = [\"create\", \"update\"] }\n", "sys/policies/acl/"+probes.entityRole)
	writeDatabaseDataProbeFixture(t, bao, root, probes.parent+"sys/policies/acl/"+issuerPolicy, map[string]string{"policy": issuerACL.String()}, nil)
	var issued databaseDataFixtureToken
	writeDatabaseDataProbeFixture(t, bao, root, probes.parent+"auth/token/create-orphan", map[string]any{
		"policies": []string{issuerPolicy}, "ttl": "1m", "no_default_policy": true, "renewable": false,
	}, &issued)
	if issued.Auth.Token == "" || issued.Auth.Token == root {
		t.Fatal("fixture observer issuer credential was not created")
	}
	probes.token = issued.Auth.Token
	return probes
}

func (p databaseDataRoundTripProbes) writePolicy(t *testing.T, bao baoClient, token, name, path string) {
	t.Helper()
	capabilities := `["read"]`
	if strings.HasPrefix(strings.TrimPrefix(path, p.child), "sys/") {
		capabilities = `["read", "sudo"]`
	}
	writeDatabaseDataProbeFixture(t, bao, token, p.parent+"sys/policies/acl/"+name, map[string]string{
		"policy": fmt.Sprintf("path %q { capabilities = %s }", path, capabilities),
	}, nil)
}

func writeDatabaseDataProbeFixture(t *testing.T, bao baoClient, token, path string, value any, result any) {
	t.Helper()
	body, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := bao.call(t.Context(), http.MethodPost, path, token, body, result); err != nil {
		t.Fatal(err)
	}
}

type databaseDataFixtureToken struct {
	Auth struct {
		Token    string   `json:"client_token"`
		Policies []string `json:"policies"`
		Uses     int      `json:"num_uses"`
		TTL      int      `json:"lease_duration"`
		Renew    bool     `json:"renewable"`
	} `json:"auth"`
}

func (p databaseDataRoundTripProbes) issue(ctx context.Context, bao baoClient, probe dborderowner.OpenBaoDatabaseDataProbe) (dborderowner.OpenBaoBindingEnrollmentCredential, error) {
	var none dborderowner.OpenBaoBindingEnrollmentCredential
	namespace, found := strings.CutPrefix(probe.Vault.Namespace+"/", p.parent)
	if !found || (namespace != "" && namespace != p.child) || probe.Vault.Origin != bao.origin {
		return none, dborderowner.ErrDenied
	}
	name := p.roles[namespace+probe.Path]
	if name == "" {
		return none, dborderowner.ErrDenied
	}
	body, err := json.Marshal(map[string]any{
		"policies": []string{name}, "ttl": "5s", "type": "service", "num_uses": 1, "no_default_policy": true,
	})
	if err != nil {
		return none, err
	}
	started := time.Now()
	var issued databaseDataFixtureToken
	if err := bao.call(ctx, http.MethodPost, p.parent+"auth/token/create/"+name, p.token, body, &issued); err != nil {
		return none, err
	}
	auth := issued.Auth
	if auth.Token == "" || auth.Token == p.token || len(auth.Policies) != 1 || auth.Policies[0] != name || auth.Uses != 1 || auth.Renew || auth.TTL <= 0 || auth.TTL > 5 {
		return none, errors.New("OpenBao did not issue the exact one-use fixture observer token")
	}
	return dborderowner.OpenBaoBindingEnrollmentCredential{Vault: probe.Vault, Path: probe.Path, Token: auth.Token, ExpiresAt: started.Add(time.Duration(auth.TTL) * time.Second)}, nil
}

func checkDatabaseDataRoundTrip(t *testing.T, bao baoClient, cfg DatabaseDataEnrollmentReconcileConfig, publication dborderowner.Publication,
	entry dborderowner.OpenBaoDatabaseDataIssuerEnrollment, role string, certificate tls.Certificate, probes databaseDataRoundTripProbes, dsn, ca string,
	kubernetesJWT func(context.Context, dborderowner.OpenBaoDatabaseDataFencePin) (string, time.Time, error),
) {
	t.Helper()
	path := probes.child + "identity/entity/id/" + entry.EntityID
	probes.writePolicy(t, bao, probes.token, probes.entityRole, path)
	probes.roles[path] = probes.entityRole
	rootCAs := x509.NewCertPool()
	if !rootCAs.AppendCertsFromPEM(cfg.TLSCA) {
		t.Fatal("fixture OpenBao TLS CA is invalid")
	}
	leaseKey, signLease, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ref := publication.Binding.Reference
	primary := publication.Vault
	primary.Namespace = "runtime"
	reads := databaseDataRoundTripReads(t, publication, primary.Namespace)
	entry.PolicyExpiresAt = entry.PolicyExpiresAt.UTC()
	pin := dborderowner.OpenBaoDatabaseDataFencePin{Scope: publication.Key.Scope, Vault: publication.Vault, Path: ref.Path, Role: role,
		ServerSPKISHA256: cfg.ServerSPKISHA256, Enrollment: entry}
	var authorizations, lookups, credentials, nativeProbes, leases int
	var probeError error
	config := dborderowner.OpenBaoDatabaseDataIssuerConfig{
		Scope: pin.Scope, Vault: pin.Vault, VaultPathPrefix: cfg.VaultPathPrefix, PrimaryVaultNamespace: primary.Namespace,
		RootCAs: rootCAs, ServerSPKISHA256: pin.ServerSPKISHA256, Timeout: 3 * time.Second, LeasePublicKey: leaseKey,
		// The fixture stands in for the independent workload ACL and active registry.
		Authorize: func(_ context.Context, access dborderowner.OpenBaoDatabaseDataAccess) (dborderowner.OpenBaoDatabaseDataAuthorization, error) {
			authorizations++
			read, found := reads[access.Selector.Key]
			if !found || read.Scope != access.Scope || read.Selector != access.Selector || read.ServiceAccountID != access.ServiceAccountID ||
				read.ClientID != access.ClientID || read.BindingDigest != access.BindingDigest || read.Binding.Vault != access.Vault ||
				read.Binding.Enrollment != access.Enrollment || ref.Path != access.Path || ref.Version != access.Version {
				return dborderowner.OpenBaoDatabaseDataAuthorization{}, dborderowner.ErrDenied
			}
			now := time.Now()
			return dborderowner.OpenBaoDatabaseDataAuthorization{Access: access, MeasuredAt: now, ExpiresAt: now.Add(3 * time.Second)}, nil
		},
		ResolveEnrollment: func(context.Context, dborderowner.OpenBaoDatabaseDataAccess) (dborderowner.OpenBaoDatabaseDataIssuerEnrollment, error) {
			lookups++
			return entry, nil
		},
		ReadCredential: func(ctx context.Context, probe dborderowner.OpenBaoDatabaseDataProbe) (dborderowner.OpenBaoBindingEnrollmentCredential, error) {
			nativeProbes++
			if probe.Pin != pin {
				return dborderowner.OpenBaoBindingEnrollmentCredential{}, dborderowner.ErrDenied
			}
			credential, err := probes.issue(ctx, bao, probe)
			if err != nil {
				probeError = err
			}
			return credential, err
		},
		// The fixture signs a fence for the known, stable native configuration.
		ReadLease: func(_ context.Context, request dborderowner.OpenBaoDatabaseDataFenceRequest) (dborderowner.OpenBaoDatabaseDataSignedFenceLease, error) {
			leases++
			if request.Pin != pin {
				return dborderowner.OpenBaoDatabaseDataSignedFenceLease{}, dborderowner.ErrDenied
			}
			now := time.Now().UTC()
			lease := dborderowner.OpenBaoDatabaseDataFenceLease{Request: request, IssuedAt: now, ValidUntil: now.Add(15 * time.Second)}
			body, err := dborderowner.OpenBaoDatabaseDataFenceProofBody(lease)
			if err != nil {
				return dborderowner.OpenBaoDatabaseDataSignedFenceLease{}, err
			}
			return dborderowner.OpenBaoDatabaseDataSignedFenceLease{Lease: lease, Signature: ed25519.Sign(signLease, body)}, nil
		},
	}
	expectedProbes := 24
	if kubernetesJWT != nil {
		expectedProbes = 28
		config.KubernetesJWT = func(ctx context.Context, found dborderowner.OpenBaoDatabaseDataFencePin) (string, time.Time, error) {
			credentials++
			return kubernetesJWT(ctx, found)
		}
	} else {
		config.LoadCertificate = func(_ context.Context, found dborderowner.OpenBaoDatabaseDataIssuerEnrollment) (tls.Certificate, error) {
			credentials++
			if found != entry {
				return tls.Certificate{}, dborderowner.ErrDenied
			}
			return certificate, nil
		}
	}
	issuer, err := dborderowner.NewOpenBaoDatabaseDataIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	var issued dborderowner.OpenBaoDatabaseDataCredential
	reader, err := dborderowner.NewOpenBaoDatabaseDataReader(dborderowner.OpenBaoDatabaseDataReaderConfig{
		InstallationID: pin.Scope.InstallationID, Vault: primary, RootCAs: rootCAs, Timeout: 3 * time.Second,
		Issue: func(ctx context.Context, access dborderowner.OpenBaoDatabaseDataAccess) (dborderowner.OpenBaoDatabaseDataCredential, error) {
			var err error
			issued, err = issuer(ctx, access)
			return issued, err
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []struct{ key, value string }{{"dsn", dsn}, {"ca", ca}} {
		read := reads[expected.key]
		read.EvidenceExpiresAt = time.Now().Add(3 * time.Second)
		value, err := reader.Read(t.Context(), read)
		if err != nil || value != expected.value {
			t.Fatalf("production read of %s failed: %v; lookups=%d credentials=%d probes=%d leases=%d; probe error: %v",
				expected.key, err, lookups, credentials, nativeProbes, leases, probeError)
		}
		err = bao.call(t.Context(), http.MethodGet, pin.Vault.Namespace+"/"+ref.Path+"?version="+ref.Version, issued.Token, nil, nil)
		if issued.Token == "" || !time.Now().Before(issued.ExpiresAt) || err == nil || !strings.HasSuffix(err.Error(), "HTTP 403") {
			t.Fatal("the production reader's native token remained usable after its first read")
		}
	}
	denied := reads["dsn"]
	denied.EvidenceExpiresAt = time.Now().Add(3 * time.Second)
	denied.Binding.SourceDigest = "sha256:" + strings.Repeat("d", 64)
	denied.BindingDigest, err = denied.Binding.BindingDigest()
	if err != nil {
		t.Fatal(err)
	}
	if value, err := reader.Read(t.Context(), denied); value != "" || issued.Token != "" || !errors.Is(err, vaultkv.ErrUnavailable) ||
		authorizations != 3 || lookups != 4 || credentials != 2 || leases != 2 || nativeProbes != expectedProbes {
		t.Fatalf("a changed binding digest reached native credential issuance: %v; authorizations=%d lookups=%d credentials=%d leases=%d probes=%d",
			err, authorizations, lookups, credentials, leases, nativeProbes)
	}
}

func databaseDataRoundTripReads(t *testing.T, publication dborderowner.Publication, primaryNamespace string) map[string]dborderowner.OpenBaoDatabaseDataRead {
	t.Helper()
	order := publication.Key.Scope
	a := order.Address
	scope := workloaddelivery.Scope{InstallationID: order.InstallationID, ClusterID: publication.Resources.ClusterID, AccountID: a.AccountID,
		ProjectID: a.ProjectID, ApplicationID: a.ApplicationID, EnvironmentID: a.EnvironmentID, ComponentID: "web",
		NamespaceUID: publication.Resources.NamespaceUID, ServiceAccountUID: uuid.NewString(), VaultNamespace: primaryNamespace,
		ProfileID: "profile", ProfileDigest: "sha256:" + strings.Repeat("a", 64), LaunchPlanDigest: "sha256:" + strings.Repeat("b", 64),
		AssignmentGeneration: "3", Revision: "2"}
	reads := make(map[string]dborderowner.OpenBaoDatabaseDataRead)
	for _, key := range publication.Keys() {
		selector := referencemeta.DatabaseWorkloadSelector{Slot: "DATABASE_" + strings.ToUpper(key), SourceID: publication.Binding.SourceID,
			Version: publication.Binding.LogicalVersion, Key: key}
		binding := referencemeta.DatabaseWorkloadBinding{Selector: selector, Vault: publication.Vault, Reference: publication.Binding.Reference,
			SourceRevision: publication.SourceRevision, SourceDigest: publication.SourceDigest, Enrollment: publication.Enrollment}
		digest, err := binding.BindingDigest()
		if err != nil {
			t.Fatal(err)
		}
		reads[key] = dborderowner.OpenBaoDatabaseDataRead{Scope: scope, ServiceAccountID: "sva00000000000000000", ClientID: "soc00000000000000000",
			Selector: selector, BindingDigest: digest, Binding: binding}
	}
	return reads
}

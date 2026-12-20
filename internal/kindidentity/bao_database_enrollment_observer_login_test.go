// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
)

func TestDatabaseEnrollmentObserverAccess(t *testing.T) {
	_, fixture := databaseDataEnrollmentFixture("https://bao.invalid")
	scope := fixture.Publication.Key.Scope
	generation := uuid.NewString()
	role, err := planDatabaseEnrollmentObserver(scope, generation)
	if err != nil {
		t.Fatal(err)
	}
	if role.Audience != DatabaseEnrollmentObserverAudience || role.Audience == DatabaseOfferReaderAudience || !databaseEnrollmentObserverName.MatchString(role.Name) {
		t.Fatal("observer has no separate audience or policy")
	}
	second, err := planDatabaseEnrollmentObserver(scope, uuid.NewString())
	if err != nil || role.Name == second.Name {
		t.Fatal("observer policy reused between incarnations")
	}
	other := scope
	other.Address.EnvironmentID = "ien-00000000000000099"
	foreign, err := planDatabaseEnrollmentObserver(other, generation)
	if err != nil || role.Name == foreign.Name {
		t.Fatal("observer policy reused between environments")
	}
	acl := databaseDataPKITestACL(t, role.PolicyBody)
	if len(acl) != 25 {
		t.Fatalf("observer has %d ACL entries", len(acl))
	}
	sudo := 0
	for path, entry := range acl {
		if strings.ContainsAny(path, "*+") || strings.Contains(path, "/data/") || strings.Contains(path, "/metadata/") {
			t.Fatal("observer can reach user data or arbitrary objects")
		}
		if slices.Equal(entry.Capabilities, []string{"read", "sudo"}) {
			if !strings.HasPrefix(path, "sys/namespaces/") && !strings.HasSuffix(path, "/sys/mounts") && !strings.HasSuffix(path, "/sys/auth") {
				t.Fatalf("unexpected elevated path: %s", path)
			}
			sudo++
		} else if !slices.Equal(entry.Capabilities, []string{"read"}) {
			t.Fatalf("observer has excess privileges on %s", path)
		}
	}
	if sudo != 3 {
		t.Fatalf("expected three protected metadata GETs, found %d", sudo)
	}
}

// Called after the native issuer and writer created the exact generation.
func checkNativeEnrollmentObserver(t *testing.T, bao baoClient, expected DatabaseEnrollmentReceipt, anchors map[string]string, controller tls.Certificate, ca []byte, apiJWT, readerJWT string) {
	t.Helper()
	ctx := t.Context()
	root := t.TempDir()
	health, err := bao.http.Get(bao.origin + "/v1/sys/health")
	if err != nil {
		t.Fatal(err)
	}
	health.Body.Close()
	cfg := DatabaseEnrollmentObserverLogin{OpenBaoOrigin: bao.origin, ServerSPKISHA256: sha256.Sum256(health.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo),
		PodName: databaseTokenTestPod, PodUID: databaseTokenTestPodUID, OpenBaoCAFile: filepath.Join(root, "root.pem"),
		KubernetesTokenFile: filepath.Join(root, "api"), ReaderTokenFile: filepath.Join(root, "observer")}
	writeDatabaseTokenFixture(t, cfg.OpenBaoCAFile, string(ca))
	writeDatabaseTokenFixture(t, cfg.KubernetesTokenFile, apiJWT)
	writeDatabaseTokenFixture(t, cfg.ReaderTokenFile, readerJWT)
	scope, generation := expected.Scope, expected.Generation
	if _, err := cfg.ReadCredential(ctx, scope, generation); err == nil {
		t.Fatal("production used a non-installed endpoint")
	}
	cred, err := cfg.readCredential(ctx, scope, generation)
	if err != nil || cred.Scope != scope || cred.Generation != generation || cred.Namespace != dbordereffect.DatabaseEnrollmentParentNamespace || cred.Token == "" || !time.Now().Before(cred.ExpiresAt) || cred.ExpiresAt.After(time.Now().Add(databaseOfferReaderTTL)) {
		t.Fatalf("observer credential unavailable: %v", err)
	}
	role, err := planDatabaseEnrollmentObserver(scope, generation)
	if err != nil {
		t.Fatal(err)
	}
	for path := range databaseDataPKITestACL(t, role.PolicyBody) {
		if record, err := bao.readDatabaseEnrollmentRecord(ctx, cred.Token, cred.Namespace+"/"+path); err != nil || record == nil {
			t.Fatalf("observer could not verify %s: %v", path, err)
		}
	}
	names, err := dbordereffect.DatabaseEnrollmentNames(scope, generation)
	if err != nil {
		t.Fatal(err)
	}
	for _, denied := range []struct{ method, path string }{
		{http.MethodGet, names.Namespace + "/iori-kv/data/customer"},
		{http.MethodGet, names.Namespace + "/iori-d5-kv/data/customer"},
		{http.MethodGet, cred.Namespace + "/sys/namespaces/iori-db-foreign"},
		{http.MethodGet, databaseEnrollmentPolicyPrefix + DatabaseEnrollmentRoleIssuerRole},
		{http.MethodGet, names.Namespace + "/auth/" + databaseCertMount + "/certs/" + names.Provisioner + "-foreign"},
		{"LIST", databaseEnrollmentAuthPrefix + "/role"},
		{http.MethodPost, role.RolePath},
		{http.MethodPost, role.PolicyPath},
		{http.MethodPost, cred.Namespace + "/auth/token/create"},
	} {
		if err := bao.call(ctx, denied.method, denied.path, cred.Token, []byte("{}"), nil); err == nil || !strings.HasSuffix(err.Error(), "HTTP 403") {
			t.Fatalf("unexpected observer permissions at %s %s: %v", denied.method, denied.path, err)
		}
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		t.Fatal("invalid test root")
	}
	reader, err := dbordereffect.NewOpenBaoDatabaseEnrollmentReader(dbordereffect.OpenBaoDatabaseEnrollmentReaderConfig{
		Origin: bao.origin, RootCAs: roots, ClientCertificate: controller, ServerSPKISHA256: cfg.ServerSPKISHA256, ReadCredential: cfg.readCredential,
	})
	if err != nil {
		t.Fatalf("observer transport: %v", err)
	}
	native, err := reader.Read(ctx, scope, generation)
	if err != nil {
		t.Fatalf("independent native read: %v", err)
	}
	verified, err := VerifyBaoDatabaseEnrollmentReadback(scope, generation, anchors, native)
	if err != nil || !reflect.DeepEqual(verified.Receipt, expected) || verified.OpenBaoServerSPKISHA256 != cfg.ServerSPKISHA256 ||
		!time.Now().Before(verified.ValidUntil) {
		t.Fatalf("independent native read did not reconstruct the exact enrollment: %v", err)
	}

	for _, bad := range []string{"other pod", "wrong audience", "new generation", "different server"} {
		changed, next := cfg, generation
		switch bad {
		case "other pod":
			changed.PodUID = uuid.NewString()
		case "wrong audience":
			changed.ReaderTokenFile = filepath.Join(root, "wrong")
			writeDatabaseTokenFixture(t, changed.ReaderTokenFile, apiJWT)
		case "new generation":
			next = uuid.NewString()
		case "different server":
			changed.ServerSPKISHA256[0] ^= 1
		}
		if token, err := changed.readCredential(ctx, scope, next); err == nil || token.Token != "" {
			t.Fatalf("issued a reader credential for %s", bad)
		}
	}
}

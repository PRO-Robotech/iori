// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	materialTestHost     = "example-rw.infrastructure.svc"
	materialTestPassword = "fixed-fixture!pass%word"
	materialTestPlan     = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

type materialFixture struct {
	cfg                                             CNPGMaterialConfig
	order                                           dborderowner.EffectOrder
	accepted                                        CNPGMaterialOrder
	current                                         CNPGMaterialCurrent
	material                                        CNPGMaterialSecrets
	probeResult                                     CNPGMaterialSQLIdentity
	broker                                          *OpenBaoBroker
	claim                                           OpenBaoBindingClaim
	currentCalls, secrets, tlsCalls, namespaceCalls int
	allowWriters                                    bool
	probeErr                                        error
	change                                          func(*CNPGMaterialCurrent)
	readErr                                         error
}

func setupMaterial(t *testing.T) *materialFixture {
	t.Helper()
	scope := dborderowner.Scope{InstallationID: "installation", Address: store.Address{AccountID: "account", ProjectID: "project",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}}
	ns := NamespaceTarget{Scope: scope, ClusterID: "infrastructure-cluster", Namespace: "infrastructure", NamespaceUID: uid(101)}
	reader := WriterIdentity{Username: "system:serviceaccount:infrastructure:binding-reader", UID: uid(108)}
	order := dborderowner.EffectOrder{Key: dborderowner.Key{Scope: scope, RequestID: "demo"}, AttemptID: uid(102), DecisionID: uid(103)}
	target := CNPGMaterialTarget{ClusterName: "example", DatabaseName: "example-application", RuntimeRoleName: "example-runtime",
		Database: "application", DatabaseOwner: "app_migration", RuntimeRole: "iori_example_app"}
	resources := dborderowner.Resources{ClusterID: ns.ClusterID, NamespaceUID: ns.NamespaceUID,
		DatabaseClusterUID: uid(104), DatabaseUID: uid(105), RuntimeRoleUID: uid(106)}
	item := func(name, id, revision string) CNPGMaterialRevision {
		return CNPGMaterialRevision{Item: CNPGMaterialItem{Name: name, UID: id}, ResourceVersion: revision}
	}
	object := func(name, id, revision string) CNPGMaterialObject {
		return CNPGMaterialObject{Revision: item(name, id, revision), Namespace: ns.Namespace, Generation: 1}
	}
	cluster := object(target.ClusterName, resources.DatabaseClusterUID, "1011")
	database := object(target.DatabaseName, resources.DatabaseUID, "1012")
	role := object(target.RuntimeRoleName, resources.RuntimeRoleUID, "1013")
	password := CNPGMaterialSecret{Revision: item("example-runtime-password", uid(109), "1014"), Namespace: ns.Namespace,
		Type: "kubernetes.io/basic-auth", Controller: role.Revision.Item, ControllerAPIVersion: "postgresql.cnpg.io/v1", ControllerKind: "DatabaseRole"}
	ca := CNPGMaterialSecret{Revision: item("example-ca", uid(110), "1015"), Namespace: ns.Namespace,
		Type: "Opaque", Controller: cluster.Revision.Item, ControllerAPIVersion: "postgresql.cnpg.io/v1", ControllerKind: "Cluster"}
	cert := testMaterialCA(t)
	f := &materialFixture{
		order: order,
		accepted: CNPGMaterialOrder{Accepted: dborderowner.AcceptedOrder{
			Admission:      dborderowner.Admission{Key: order.Key, AttemptID: order.AttemptID, DecisionID: order.DecisionID, Class: spec.DatabaseClassPostgresSmall},
			EvidenceDigest: materialTestPlan, AcceptedAt: time.Now().Add(-time.Minute)},
			Pin:                dborderowner.ResourceAttestation{Key: order.Key, AttemptID: order.AttemptID, Resources: resources},
			ProviderPlanDigest: materialTestPlan, Target: target},
		current: CNPGMaterialCurrent{Namespace: ns, Reader: reader,
			Cluster: CNPGMaterialCluster{CNPGMaterialObject: cluster, Ready: true, ReadyGeneration: 1, Primary: "example-1",
				ServerCASecret: ca.Revision.Item.Name, OperatorGeneratedServerCA: true},
			Database: CNPGMaterialDatabase{CNPGMaterialObject: database, ClusterName: target.ClusterName, Name: target.Database,
				Owner: target.DatabaseOwner, Applied: true, ObservedGeneration: 1},
			RuntimeRole: CNPGMaterialRole{CNPGMaterialObject: role, ClusterName: target.ClusterName, Name: target.RuntimeRole,
				Login: true, Applied: true, Generated: true, ObservedGeneration: 1, PasswordSecret: password.Revision.Item.Name,
				PasswordVersion: password.Revision.ResourceVersion},
			PasswordSecret: password, CASecret: ca},
		material: CNPGMaterialSecrets{Query: CNPGMaterialSecretQuery{Namespace: ns, PasswordSecret: password.Revision, CASecret: ca.Revision},
			Reader: reader, Username: []byte(target.RuntimeRole), Password: []byte(materialTestPassword), PublicCA: cert},
		probeResult:  CNPGMaterialSQLIdentity{Database: target.Database, SessionUser: target.RuntimeRole, CurrentUser: target.RuntimeRole, Primary: true},
		allowWriters: true,
	}
	f.cfg = CNPGMaterialConfig{
		Namespace: ns,
		Reader:    reader,
		VerifyNamespace: func(_ context.Context, got NamespaceTarget) error {
			f.namespaceCalls++
			if got != ns {
				t.Fatal("queried the wrong namespace")
			}
			return nil
		},
		ReadOrder: func(_ context.Context, got dborderowner.EffectOrder) (CNPGMaterialOrder, error) {
			if got != order {
				t.Fatal("lookup escaped the exact accepted order")
			}
			return f.accepted, nil
		},
		ReadCurrent: func(_ context.Context, got CNPGMaterialQuery) (CNPGMaterialCurrent, error) {
			f.currentCalls++
			if got != (CNPGMaterialQuery{Namespace: ns, Cluster: cluster.Revision.Item, Database: database.Revision.Item,
				RuntimeRole: role.Revision.Item, PasswordSecret: password.Revision.Item.Name, CASecret: ca.Revision.Item.Name}) {
				t.Fatal("queried status beyond the frozen target")
			}
			c := f.current
			if c.MeasuredAt.IsZero() {
				c.MeasuredAt = time.Now()
			}
			if f.currentCalls == 2 && f.change != nil {
				f.change(&c)
			}
			return c, f.readErr
		},
		ReadSecrets: func(_ context.Context, got CNPGMaterialSecretQuery) (CNPGMaterialSecrets, error) {
			f.secrets++
			if got.Namespace != ns || got.PasswordSecret != password.Revision || got.CASecret != ca.Revision {
				t.Fatal("looked up secret bytes outside the approved revisions")
			}
			m := f.material
			m.MeasuredAt = time.Now()
			return m, f.readErr
		},
		VerifyWriters: func(_ context.Context, proof CNPGMaterialSourceProof) (bool, error) {
			if proof.Order != order || proof.Namespace != ns || proof.Reader != reader || proof.ProviderPlanDigest != materialTestPlan ||
				proof.RuntimeRole != role.Revision || proof.PasswordSecret != password.Revision || proof.CASecret != ca.Revision {
				t.Fatal("writer evidence did not cover the exact material")
			}
			return f.allowWriters, nil
		},
		VerifyPostgres: func(_ context.Context, probe CNPGMaterialProbe) (CNPGMaterialSQLIdentity, error) {
			f.tlsCalls++
			endpoint, err := url.Parse(probe.DSN)
			if err != nil {
				t.Fatal("invalid generated connection URL")
			}
			pass, ok := endpoint.User.Password()
			if !ok || pass != materialTestPassword || endpoint.User.Username() != target.RuntimeRole ||
				endpoint.Scheme != "postgresql" || endpoint.Host != materialTestHost+":5432" || endpoint.Path != "/"+target.Database ||
				endpoint.Query().Get("sslmode") != "verify-full" || endpoint.Query().Has("sslrootcert") ||
				probe.TLS == nil || probe.TLS.ServerName != materialTestHost || probe.TLS.InsecureSkipVerify ||
				probe.TLS.MinVersion != tls.VersionTLS12 || probe.TLS.RootCAs == nil || probe.RequireAuth != "scram-sha-256" {
				t.Fatal("wrong SQL identity or TLS constraints")
			}
			roots := x509.NewCertPool()
			if !roots.AppendCertsFromPEM(cert) || !probe.TLS.RootCAs.Equal(roots) {
				t.Fatal("the SQL trust store differs from the generated public CA")
			}
			return f.probeResult, f.probeErr
		},
	}

	source := "db-" + strings.Repeat("a", 64)
	binding := dborderowner.Binding{SourceID: source, LogicalVersion: "initial",
		Reference: workloaddelivery.Reference{Path: brokerTestPrefix + "/" + source, Version: "1"}}
	broker := &OpenBaoBroker{config: OpenBaoBrokerConfig{
		Scope: scope, Vault: vaultkv.Endpoint{Origin: "https://openbao.example", KVMount: "infra/binding", Namespace: "owner/fixture",
			AuthMode: vaultkv.AuthProtectedOAuth}, VaultPathPrefix: brokerTestPrefix,
		Identity: OpenBaoBrokerIdentity{Principal: "fixture-publisher", UID: uid(107)}, FingerprintKeyID: "fixture-key",
		FingerprintKey: sha256.Sum256([]byte("fixture-key")), ExpectedBinding: func(dborderowner.Key) (dborderowner.Binding, error) { return binding, nil },
	}}
	f.broker = broker
	approvedTarget, descriptor, err := broker.prepare(order)
	if err != nil {
		t.Fatal(err)
	}
	dsn := "postgresql://iori_example_app:fixed-fixture%21pass%25word@" + materialTestHost + ":5432/application?connect_timeout=5&sslmode=verify-full"
	digest, err := broker.BindingPayloadDigest(order, OpenBaoBindingValues{DSN: dsn, CA: string(cert)})
	if err != nil {
		t.Fatal(err)
	}
	f.claim = OpenBaoBindingClaim{Target: approvedTarget, Request: dborderowner.EffectRequest{RequestID: uid(111),
		Intent: dborderowner.EffectIntent{Order: order, Operation: descriptor.Operation, TargetDigest: descriptor.TargetDigest,
			ProviderPlanDigest: materialTestPlan, PlanDigest: descriptor.PlanDigest, Principal: descriptor.Principal,
			PrincipalUID: descriptor.PrincipalUID, BindingPayloadDigest: digest}}}
	return f
}

func testMaterialCA(t *testing.T) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestCNPGMaterialConfirmsGeneratedCredentialAndExactHMAC(t *testing.T) {
	f := setupMaterial(t)
	material, err := json.Marshal(f.material)
	if err != nil || strings.Contains(string(material), materialTestPassword) ||
		strings.Contains(fmt.Sprintf("%+v %#v", f.material, f.material), materialTestPassword) {
		t.Fatal("native reader material escaped redacted formatting")
	}
	authority, err := NewCNPGMaterialAuthority(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := authority.VerifyClaim(context.Background(), f.broker, f.claim)
	if err != nil {
		t.Fatal(err)
	}
	if proof.Order != f.order || proof.PasswordSecret != f.material.Query.PasswordSecret || proof.CASecret != f.material.Query.CASecret ||
		proof.ValidUntil.Before(time.Now()) || proof.ValidUntil.Sub(proof.ObservedAt) > maxOpenBaoBindingTTL ||
		f.namespaceCalls != 2 || f.currentCalls != 2 || f.secrets != 1 || f.tlsCalls != 1 {
		t.Fatal("the proof does not pin exactly one current source and verified login")
	}
	text, err := json.Marshal(proof)
	if err != nil || strings.Contains(string(text), materialTestPassword) || strings.Contains(string(text), "BEGIN CERTIFICATE") {
		t.Fatal("native material escaped redacted evidence")
	}
}

func TestCNPGMaterialRejectsUntrustedOrChangedNativeEvidence(t *testing.T) {
	cases := []struct {
		name          string
		change        func(*materialFixture)
		reads, probes int
	}{
		{"wrong Vault namespace", func(f *materialFixture) { f.claim.Target.Vault.Namespace = "other" }, 0, 0},
		{"wrong broker identity", func(f *materialFixture) { f.claim.Request.Intent.PrincipalUID = uid(999) }, 0, 0},
		{"other accepted decision", func(f *materialFixture) { f.accepted.Accepted.DecisionID = uid(999) }, 0, 0},
		{"other namespace UID", func(f *materialFixture) { f.accepted.Pin.Resources.NamespaceUID = uid(999) }, 0, 0},
		{"other Cluster UID", func(f *materialFixture) { f.current.Cluster.Revision.Item.UID = uid(999) }, 0, 0},
		{"Database deleting", func(f *materialFixture) { f.current.Database.Deleting = true }, 0, 0},
		{"other Database owner", func(f *materialFixture) { f.current.Database.Owner = "postgres" }, 0, 0},
		{"stale Database generation", func(f *materialFixture) { f.current.Database.Generation++ }, 0, 0},
		{"role outside the Cluster", func(f *materialFixture) { f.current.RuntimeRole.ClusterName = "other" }, 0, 0},
		{"role privilege elevation", func(f *materialFixture) { f.current.RuntimeRole.Privileged = true }, 0, 0},
		{"pending PasswordSecretChange", func(f *materialFixture) { f.current.RuntimeRole.PasswordVersion = "obsolete" }, 0, 0},
		{"expired password", func(f *materialFixture) { f.current.RuntimeRole.PasswordExpiry = time.Now().Add(-time.Minute) }, 0, 0},
		{"password owned by Cluster", func(f *materialFixture) { f.current.PasswordSecret.Controller = f.current.Cluster.Revision.Item }, 0, 0},
		{"CA owned by DatabaseRole", func(f *materialFixture) { f.current.CASecret.Controller = f.current.RuntimeRole.Revision.Item }, 0, 0},
		{"other reader", func(f *materialFixture) { f.current.Reader.UID = uid(999) }, 0, 0},
		{"cached status", func(f *materialFixture) { f.current.MeasuredAt = time.Now().Add(-time.Minute) }, 0, 0},
		{"no writer proof", func(f *materialFixture) { f.allowWriters = false }, 0, 0},
		{"mixed secret observation", func(f *materialFixture) { f.material.Query.PasswordSecret.ResourceVersion = "obsolete" }, 1, 0},
		{"different login in Secret", func(f *materialFixture) { f.material.Username = []byte("postgres") }, 1, 0},
		{"CA contains private key", func(f *materialFixture) {
			f.material.PublicCA = append(f.material.PublicCA, []byte("-----BEGIN PRIVATE KEY-----")...)
		}, 1, 0},
		{"wrong SQL SessionUser", func(f *materialFixture) { f.probeResult.SessionUser = "postgres" }, 1, 1},
		{"standby SQL connection", func(f *materialFixture) { f.probeResult.Primary = false }, 1, 1},
		{"unverified TLS", func(f *materialFixture) { f.probeErr = errors.New(materialTestPassword) }, 1, 1},
		{"rotation during TLS", func(f *materialFixture) {
			f.change = func(c *CNPGMaterialCurrent) { c.PasswordSecret.Revision.ResourceVersion = "updated" }
		}, 1, 1},
		{"wrong payload fingerprint", func(f *materialFixture) { f.claim.Request.Intent.BindingPayloadDigest = materialTestPlan }, 1, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := setupMaterial(t)
			tc.change(f)
			authority, err := NewCNPGMaterialAuthority(f.cfg)
			if err != nil {
				t.Fatal(err)
			}
			proof, err := authority.VerifyClaim(context.Background(), f.broker, f.claim)
			if err == nil || strings.Contains(err.Error(), materialTestPassword) || proof != (CNPGMaterialSourceProof{}) ||
				f.secrets != tc.reads || f.tlsCalls != tc.probes {
				t.Fatalf("invalid source was accepted, leaked data or reached an unintended stage (reads %d, probes %d)", f.secrets, f.tlsCalls)
			}
		})
	}
}

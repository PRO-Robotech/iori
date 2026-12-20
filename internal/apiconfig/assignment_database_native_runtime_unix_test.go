//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderproof"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
)

func nativeRuntimeSelectionFixture() assignmentControllerConfig {
	const path = "/var/run/iori/database-qualification/"
	return assignmentControllerConfig{
		DatabaseOrderDirectory: &assignmentDatabaseOrderDirectory{
			EnrollmentReport: &assignmentDatabaseEnrollmentReport{EnrollmentVersion: kindidentity.DatabaseEnrollmentKubernetesVersion, OpenBaoProfileFile: databaseEnrollmentReportProfileFile},
			PublicationPeer:  &AssignmentDatabasePublicationPeer{UseActiveAssignment: true}, StatusPeer: &AssignmentDatabaseStatusPeer{}},
		DatabaseOrderAudit: &assignmentDatabaseOrderAudit{ItemReader: &assignmentDatabaseOrderItemReader{}}, DatabaseOpenBaoAudit: &assignmentDatabaseOpenBaoAudit{},
		DatabaseOrderRuntime: &assignmentDatabaseNativeRuntime{
			CNPGFile: path + "provider.json", CapturePublicKeyFile: path + "capture.pub", Audience: "database-provider", MaxPermit: Duration(2 * time.Second), PollInterval: Duration(time.Second),
			DiscoveryTimeout: Duration(2 * time.Second), ReconcileTimeout: Duration(15 * time.Second),
			Close: assignmentDatabaseCloseVerification{SQL: AssignmentDatabaseQualificationSQLConfig{
				Directory:  Database{DSNFile: path + "qualification-directory.dsn", CAFile: path + "ca.crt"},
				Connection: Database{DSNFile: path + "qualification.dsn", CAFile: path + "ca.crt"}, ClientCommonName: "iori_database_qualification"}},
		},
	}
}

func TestInstalledDatabaseRuntimeSelection(t *testing.T) {
	if err := (assignmentControllerConfig{}).validateDatabaseRuntime(false); err != nil {
		t.Fatal(err)
	}
	if err := nativeRuntimeSelectionFixture().validateDatabaseRuntime(false); err != nil {
		t.Fatal(err)
	}
	if err := nativeRuntimeSelectionFixture().validateDatabaseRuntime(true); err == nil {
		t.Fatal("installed and caller-supplied writer factories were combined")
	}
	for name, mutate := range map[string]func(*assignmentControllerConfig){
		"no factory with audit":  func(c *assignmentControllerConfig) { c.DatabaseOrderRuntime = nil },
		"no active directory":    func(c *assignmentControllerConfig) { c.DatabaseOrderDirectory = nil },
		"missing V2 report":      func(c *assignmentControllerConfig) { c.DatabaseOrderDirectory.EnrollmentReport = nil },
		"certificate enrollment": func(c *assignmentControllerConfig) { c.DatabaseOrderDirectory.EnrollmentReport.EnrollmentVersion = 1 },
		"fixed publication scope": func(c *assignmentControllerConfig) {
			c.DatabaseOrderDirectory.PublicationPeer.UseActiveAssignment = false
		},
		"missing status peer":   func(c *assignmentControllerConfig) { c.DatabaseOrderDirectory.StatusPeer = nil },
		"missing native audit":  func(c *assignmentControllerConfig) { c.DatabaseOrderAudit = nil },
		"missing item reader":   func(c *assignmentControllerConfig) { c.DatabaseOrderAudit.ItemReader = nil },
		"missing OpenBao audit": func(c *assignmentControllerConfig) { c.DatabaseOpenBaoAudit = nil },
		"permit outlives proof": func(c *assignmentControllerConfig) {
			c.DatabaseOrderRuntime.MaxPermit = Duration(dborderproof.MaxValidity + 1)
		},
		"missing discovery deadline": func(c *assignmentControllerConfig) { c.DatabaseOrderRuntime.DiscoveryTimeout = 0 },
		"late discovery": func(c *assignmentControllerConfig) {
			c.DatabaseOrderRuntime.DiscoveryTimeout = Duration(assignmentDatabaseOwnerLease + 1)
		},
		"missing capture verifier": func(c *assignmentControllerConfig) { c.DatabaseOrderRuntime.CapturePublicKeyFile = "" },
		"no polling":               func(c *assignmentControllerConfig) { c.DatabaseOrderRuntime.PollInterval = 0 },
		"late reconcile": func(c *assignmentControllerConfig) {
			c.DatabaseOrderRuntime.ReconcileTimeout = Duration(assignmentDatabaseOwnerLease + 1)
		},
		"controller as qualification": func(c *assignmentControllerConfig) {
			c.DatabaseOrderRuntime.Close.SQL.ClientCommonName = "iori_controller"
		},
		"use directory to read journal": func(c *assignmentControllerConfig) {
			c.DatabaseOrderRuntime.Close.SQL.Connection = c.DatabaseOrderRuntime.Close.SQL.Directory
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := nativeRuntimeSelectionFixture()
			mutate(&c)
			if c.validateDatabaseRuntime(false) == nil {
				t.Fatal("invalid authority profile accepted")
			}
		})
	}
}

func TestKindDatabaseRuntimeRequiresTimeBeyondQualificationAudit(t *testing.T) {
	const floor = dbordereffect.CNPGKindQualificationAuditFloor
	cfg := nativeRuntimeSelectionFixture()
	cfg.DatabaseOrderRuntime.ReconcileTimeout = Duration(floor)
	if err := cfg.validateDatabaseRuntime(false); err != nil {
		t.Fatalf("external audit profile: %v", err)
	}
	cfg.DatabaseOrderAudit.KindConfigurationSHA256 = "installed-kind-audit"
	if err := cfg.validateDatabaseRuntime(false); err == nil {
		t.Fatal("accepted a timeout consumed entirely by audit windows")
	}
	cfg.DatabaseOrderRuntime.ReconcileTimeout = Duration(25 * time.Second)
	if err := cfg.validateDatabaseRuntime(false); err != nil {
		t.Fatalf("installed Kind profile: %v", err)
	}
}

func TestInstalledDatabaseCloseRequiresExactLiveAssignment(t *testing.T) {
	f := newAssignmentDatabaseOwnerFixture(t)
	owner := f.session.Runtime.Owner
	binding := f.session.Binding
	registry := dborderbridge.InstallationRegistry{InstallationID: binding.Scope.InstallationID, ClusterID: binding.ClusterID, Targets: f.targets, ControllerID: binding.ControllerID, HomeAccountID: binding.HomeAccountID}
	c := nativeRuntimeSelectionFixture().DatabaseOrderRuntime.Close
	pub, _ := databaseOrderGuardKey(t)
	c.Proof = AssignmentDatabaseDecisionPin{Issuer: "close-authority", KeyID: "close", PublicKeyFile: writeFile(t, protectedFixtureDir(t), "close.pub", []byte(base64.RawURLEncoding.EncodeToString(pub)), 0600)}
	if err := c.bind(&owner, registry, binding, f.workload.embedded.wal, c.SQL.Directory.DSNFile); !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatalf("aliased directory file: %v", err)
	}
	if err := c.bind(&owner, registry, binding, f.workload.embedded.wal); err != nil {
		t.Fatal(err)
	}
	bad := dborderowner.EffectOrder{}
	if ok, until, err := owner.Proof.Checks.Close(t.Context(), bad); err != nil || ok || !until.IsZero() {
		t.Fatalf("foreign order reached SQL: %v", err)
	}
	bad.Key.Scope = binding.Scope
	canceled, stop := context.WithCancel(t.Context())
	stop()
	if ok, until, err := owner.Proof.Checks.Close(canceled, bad); !errors.Is(err, dborderowner.ErrUnavailable) || ok || !until.IsZero() {
		t.Fatalf("canceled proof: %v", err)
	}
	if ok, until, err := owner.Proof.Checks.Close(t.Context(), bad); !errors.Is(err, dborderowner.ErrUnavailable) || ok || !until.IsZero() {
		t.Fatalf("missing qualification material: %v", err)
	}
	current := binding
	current.ExpiresAt = current.ExpiresAt.Add(time.Minute)
	if !binding.CoversLease(current) {
		t.Fatal("fresh observation lost the enrolled lease")
	}
	current.Revision++
	if binding.CoversLease(current) {
		t.Fatal("an increased spec revision could authorize the old order")
	}
}

func TestInstalledDatabaseSessionWipesKeysOnFailureOrDrain(t *testing.T) {
	for _, bad := range []bool{false, true} {
		f := newAssignmentDatabaseOwnerFixture(t)
		f.workload.databaseNative = &loadedAssignmentDatabaseNative{}
		enrolled := f.session.ConfirmedScopeEnrollment
		b := enrolled.Binding
		runtime := f.session.Runtime
		runtime.Owner.Targets = nil
		registry := &dborderbridge.InstallationRegistry{InstallationID: b.Scope.InstallationID, ControllerID: b.ControllerID, HomeAccountID: b.HomeAccountID,
			ClusterID: b.ClusterID, VaultAudience: b.VaultAudience, Workload: runtime.Owner.InstallationWorkload, Targets: f.targets}
		keys := &dborderbridge.NativeEffectSigningConfig{}
		runtime.Owner.EffectSigning = keys
		var material []ed25519.PrivateKey
		for _, key := range []*ed25519.PrivateKey{&keys.Permit.PrivateKey, &keys.Outcome.PrivateKey, &keys.Resources.PrivateKey, &keys.Publication.PrivateKey, &runtime.Owner.OpenBao.IssuanceSigningKey} {
			_, *key = databaseOrderGuardKey(t)
			material = append(material, *key)
		}
		if bad {
			runtime.Owner.ControllerID = "foreign-controller"
		}
		f.workload.databaseOrderRuntime = func(context.Context, AssignmentDatabaseOrderRuntimeEnrollment) (NativeDatabaseOrderRuntime, time.Time, error) {
			return runtime, b.ExpiresAt, nil
		}
		open := f.workload.openDatabaseOrderScope(f.cfg, registry, func(context.Context, fenceproof.Address) (dborderbridge.ConfirmedScopeEnrollment, error) {
			return enrolled, nil
		})
		session, err := open(t.Context(), fenceproof.Address(b.Scope.Address), b.Generation, b.Revision)
		if bad {
			if !errors.Is(err, dborderowner.ErrDenied) || session.Release != nil || session.Run != nil {
				t.Fatalf("cross-controller session: %v", err)
			}
		} else {
			if err != nil || session.Release == nil || session.Run == nil {
				t.Fatalf("valid session: %v", err)
			}
			for _, key := range material {
				if bytes.Equal(key, make([]byte, ed25519.PrivateKeySize)) {
					t.Fatal("a prepared key was wiped before handoff")
				}
			}
			session.Release()
			session.Release()
		}
		for _, key := range material {
			if !bytes.Equal(key, make([]byte, ed25519.PrivateKeySize)) {
				t.Fatal("key material survived cancellation")
			}
		}
	}
}

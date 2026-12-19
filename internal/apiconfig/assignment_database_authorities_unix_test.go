//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func TestAssignmentDatabaseAuthoritiesBindInstalledOwner(t *testing.T) {
	f, registry, supplied := assignmentDatabaseAuthoritiesFixture(t)
	want := f.session.Runtime.Owner
	kube := f.workload.embedded.effect.Kubernetes
	runtime, err := f.workload.bindAssignmentDatabaseAuthorities(t.Context(), registry, f.session.Binding, supplied)
	if err != nil {
		t.Fatal(err)
	}
	owner := runtime.Owner
	if owner.Targets != f.targets || owner.ControllerID != want.ControllerID ||
		owner.ControllerHomeAccountID != want.ControllerHomeAccountID ||
		owner.InstallationWorkload.TargetID != want.InstallationWorkload.TargetID ||
		owner.InstallationWorkload.ComponentID != want.InstallationWorkload.ComponentID ||
		!slices.Equal(owner.InstallationWorkload.RequiredPlatforms, want.InstallationWorkload.RequiredPlatforms) ||
		!owner.Registry.EnvironmentScoped || owner.Registry.Scope != f.scope ||
		owner.Registry.ClusterID != want.Registry.ClusterID || owner.Registry.NamespaceUID != want.Registry.NamespaceUID ||
		owner.Registry.Vault != want.Registry.Vault || owner.Registry.VaultPathPrefix != want.Registry.VaultPathPrefix ||
		owner.CNPG.Writer.Origin != kube.Origin || owner.CNPG.Writer.CAFile != kube.CAFile {
		t.Fatal("installation coordinates were lost during native owner preparation")
	}
	cnpg, openbao := owner.CNPG, owner.OpenBao
	for _, ns := range []dbordereffect.NamespaceTarget{
		cnpg.Writer.Namespace, cnpg.Admission.Namespace, cnpg.Observer.Namespace, cnpg.Plan.Profile.Namespace, openbao.Material.Namespace,
	} {
		if ns != want.CNPG.Writer.Namespace {
			t.Fatal("native authority received a different infrastructure namespace")
		}
	}
	for _, writer := range []dbordereffect.WriterIdentity{cnpg.Writer.Writer, cnpg.Admission.Writer, cnpg.Observer.Writer, cnpg.Plan.Profile.Writer} {
		if writer != want.CNPG.Writer.Writer {
			t.Fatal("CNPG authority received a different writer identity")
		}
	}
	if openbao.Material.Reader != supplied.Owner.OpenBao.Material.Reader || cnpg.Plan.Profile.OperatorImage != supplied.Owner.CNPG.Plan.Profile.OperatorImage {
		t.Fatal("factory-supplied independent reader or plan was changed")
	}
	broker, issuer, enrollment, current, observer := openbao.Broker, openbao.NativeIssuer, openbao.Enrollment, openbao.Current, openbao.Observer
	for _, source := range []dbordereffect.OpenBaoAuditSource{issuer.Audit, enrollment.Audit, current.Audit, observer.Audit} {
		if source != broker.AuditClock.Source || source.Vault != want.Registry.Vault {
			t.Fatal("native OpenBao authority received a different audit source or endpoint")
		}
	}
	for _, scope := range []dborderowner.Scope{broker.Scope, issuer.Scope, enrollment.Scope, current.Scope, observer.Scope} {
		if scope != f.scope {
			t.Fatal("native OpenBao authority received a different tenant scope")
		}
	}
	for _, prefix := range []string{broker.VaultPathPrefix, issuer.VaultPathPrefix, enrollment.VaultPathPrefix, current.VaultPathPrefix, observer.VaultPathPrefix} {
		if prefix != owner.Registry.VaultPathPrefix {
			t.Fatal("native OpenBao authority received a different data prefix")
		}
	}
	if broker.Vault != want.Registry.Vault || issuer.ServerSPKISHA256 != broker.ServerSPKISHA256 || enrollment.ServerSPKISHA256 != broker.ServerSPKISHA256 ||
		issuer.Generation != enrollment.Generation || current.Broker != broker.Identity || observer.Identity != broker.Identity ||
		current.FingerprintKeyID != broker.FingerprintKeyID || observer.FingerprintKeyID != broker.FingerprintKeyID ||
		current.FingerprintKey != broker.FingerprintKey || !issuer.EnvironmentScoped || !enrollment.EnvironmentScoped ||
		!current.EnvironmentScoped || !observer.EnvironmentScoped {
		t.Fatal("native OpenBao authorities received inconsistent enrollment")
	}
	if supplied.Owner.OpenBao.Broker.Vault != (vaultkv.Endpoint{}) || supplied.Owner.Targets != nil {
		t.Fatal("binding mutated the factory runtime")
	}
	owner.InstallationWorkload.RequiredPlatforms[0] = "foreign"
	if f.workload.config.DatabaseOrderRegistry.RequiredPlatforms[0] != "linux/amd64" {
		t.Fatal("bound runtime aliases the installed platform slice")
	}
}

func TestAssignmentDatabaseAuthoritiesRejectConflictsDuringPreparation(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*dborderbridge.NativeOwnerConfig)
		want error
	}{
		{"scope", func(o *dborderbridge.NativeOwnerConfig) { o.Registry.Scope.Address.ProjectID = "foreign" }, dborderowner.ErrDenied},
		{"controller", func(o *dborderbridge.NativeOwnerConfig) { o.ControllerID = "foreign" }, dborderowner.ErrDenied},
		{"installation workload", func(o *dborderbridge.NativeOwnerConfig) { o.InstallationWorkload.ComponentID = "foreign" }, dborderowner.ErrDenied},
		{"platforms", func(o *dborderbridge.NativeOwnerConfig) { o.InstallationWorkload.RequiredPlatforms = []string{} }, dborderowner.ErrDenied},
		{"Kubernetes origin", func(o *dborderbridge.NativeOwnerConfig) { o.CNPG.Writer.Origin = "https://foreign.test" }, dborderowner.ErrDenied},
		{"Kubernetes CA", func(o *dborderbridge.NativeOwnerConfig) { o.CNPG.Writer.CAFile = "foreign" }, dborderowner.ErrDenied},
		{"admission writer", func(o *dborderbridge.NativeOwnerConfig) { o.CNPG.Admission.Writer.UID = "foreign" }, dborderowner.ErrDenied},
		{"observer namespace", func(o *dborderbridge.NativeOwnerConfig) { o.CNPG.Observer.Namespace.Namespace = "foreign" }, dborderowner.ErrDenied},
		{"plan environment", func(o *dborderbridge.NativeOwnerConfig) {
			o.CNPG.Plan.Profile.Namespace.Scope.Address.EnvironmentID = "foreign"
		}, dborderowner.ErrDenied},
		{"material namespace lifetime", func(o *dborderbridge.NativeOwnerConfig) { o.OpenBao.Material.Namespace.NamespaceUID = "foreign" }, dborderowner.ErrDenied},
		{"broker namespace", func(o *dborderbridge.NativeOwnerConfig) { o.OpenBao.Broker.Vault.Namespace = "foreign" }, dborderowner.ErrDenied},
		{"broker audit mount", func(o *dborderbridge.NativeOwnerConfig) { o.OpenBao.Broker.AuditClock.Source.Vault.KVMount = "foreign" }, dborderowner.ErrDenied},
		{"issuer audit device", func(o *dborderbridge.NativeOwnerConfig) { o.OpenBao.NativeIssuer.Audit.DeviceID = "foreign" }, dborderowner.ErrDenied},
		{"issuer serving key", func(o *dborderbridge.NativeOwnerConfig) { o.OpenBao.NativeIssuer.ServerSPKISHA256[0] = 9 }, dborderowner.ErrDenied},
		{"issuer incarnation", func(o *dborderbridge.NativeOwnerConfig) { o.OpenBao.NativeIssuer.Generation = "foreign" }, dborderowner.ErrDenied},
		{"enrollment tenant", func(o *dborderbridge.NativeOwnerConfig) { o.OpenBao.Enrollment.Scope.Address.AccountID = "foreign" }, dborderowner.ErrDenied},
		{"current reader data prefix", func(o *dborderbridge.NativeOwnerConfig) { o.OpenBao.Current.VaultPathPrefix = "database/data/foreign" }, dborderowner.ErrDenied},
		{"current reader publisher", func(o *dborderbridge.NativeOwnerConfig) { o.OpenBao.Current.Broker.Principal = "foreign" }, dborderowner.ErrDenied},
		{"observer fingerprint key ID", func(o *dborderbridge.NativeOwnerConfig) { o.OpenBao.Observer.FingerprintKeyID = "foreign" }, dborderowner.ErrDenied},
		{"observer audit namespace incarnation", func(o *dborderbridge.NativeOwnerConfig) { o.OpenBao.Observer.Audit.NamespaceID = "foreign" }, dborderowner.ErrDenied},
		{"registry prefix outside installed mount", func(o *dborderbridge.NativeOwnerConfig) { o.Registry.VaultPathPrefix = "foreign/data/orders" }, dborderowner.ErrDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, registry, supplied := assignmentDatabaseAuthoritiesFixture(t)
			tc.edit(&supplied.Owner)
			session, err := openAssignmentDatabaseAuthoritiesFixture(t, f, registry, supplied)
			if !errors.Is(err, tc.want) || session != nil || f.targets.calls != 0 {
				t.Fatalf("conflicting factory pin opened a session: %v", err)
			}
		})
	}
}

func TestAssignmentDatabaseAuthoritiesRunWithSparseFactoryOutput(t *testing.T) {
	f, registry, supplied := assignmentDatabaseAuthoritiesFixture(t)
	run, err := openAssignmentDatabaseAuthoritiesFixture(t, f, registry, supplied)
	if err != nil || run == nil {
		t.Fatalf("confirmed assignment did not prepare a session: %v", err)
	}
	if err := run(t.Context()); !errors.Is(err, dborderowner.ErrDenied) || f.targets.calls != 1 {
		t.Fatalf("running owner did not reach the existing live target check: %v, reads=%d", err, f.targets.calls)
	}
}

func TestAssignmentDatabaseEnrollmentIsReconfirmedBeforeOpeningNativeOwner(t *testing.T) {
	f, registry, supplied := assignmentDatabaseAuthoritiesFixture(t)
	// An owner without an admission signer fails during setup. A withdrawn
	// enrollment must stop the session before it gets to that setup.
	supplied.Owner.Admission = nil
	run, err := openAssignmentDatabaseAuthoritiesFixture(t, f, registry, supplied)
	if err != nil || run == nil {
		t.Fatalf("could not prepare the previously confirmed enrollment: %v", err)
	}
	if err := run(t.Context()); !errors.Is(err, dborderowner.ErrDenied) || f.targets.calls != 1 {
		t.Fatalf("the withdrawn binding reached native setup before reconfirmation: %v, reads=%d", err, f.targets.calls)
	}
}

func assignmentDatabaseAuthoritiesFixture(t *testing.T) (*assignmentDatabaseOwnerFixture, dborderbridge.InstallationRegistry, NativeDatabaseOrderRuntime) {
	t.Helper()
	f := newAssignmentDatabaseOwnerFixture(t)
	f.cfg.PollInterval, f.cfg.Timeout = Duration(time.Second), Duration(time.Second)
	binding, owner := f.session.Binding, f.session.Runtime.Owner
	registry := dborderbridge.InstallationRegistry{
		InstallationID: binding.Scope.InstallationID, ControllerID: binding.ControllerID, HomeAccountID: binding.HomeAccountID,
		ClusterID: binding.ClusterID, VaultAudience: binding.VaultAudience, Workload: owner.InstallationWorkload, Targets: f.targets,
	}
	supplied := f.session.Runtime
	supplied.Owner = dborderbridge.NativeOwnerConfig{
		Admission: owner.Admission,
		Registry:  dborderowner.Config{VaultPathPrefix: owner.Registry.VaultPathPrefix},
	}
	supplied.Owner.CNPG.Plan.Profile.OperatorImage = "approved"
	supplied.Owner.CNPG.Writer.Namespace.Scope.InstallationID = f.scope.InstallationID
	supplied.Owner.CNPG.Admission.Writer.Username = owner.CNPG.Writer.Writer.Username
	bao := &supplied.Owner.OpenBao
	bao.Material.Reader = dbordereffect.WriterIdentity{Username: "material-reader", UID: "independent"}
	bao.Broker.AuditClock.Source = dbordereffect.OpenBaoAuditSource{
		DeviceID: "device", DeviceEpoch: "epoch", NamespaceID: "namespace-id", MountAccessor: "mount-id",
	}
	bao.Broker.Identity = dbordereffect.OpenBaoBrokerIdentity{Principal: "publisher", UID: "publisher-uid"}
	bao.Broker.ServerSPKISHA256[0] = 1
	bao.Broker.FingerprintKeyID, bao.Broker.FingerprintKey[0] = "fingerprint", 2
	bao.Enrollment.Generation = "openbao-generation"
	bao.Current.Broker.Principal = bao.Broker.Identity.Principal
	return f, registry, supplied
}

func openAssignmentDatabaseAuthoritiesFixture(t *testing.T, f *assignmentDatabaseOwnerFixture, registry dborderbridge.InstallationRegistry,
	supplied NativeDatabaseOrderRuntime,
) (func(context.Context) error, error) {
	t.Helper()
	confirmed := dborderbridge.ConfirmedScopeEnrollment{Binding: f.session.Binding, Enrollment: f.session.Enrollment}
	f.workload.databaseOrderRuntime = func(_ context.Context, got dborderbridge.ConfirmedScopeEnrollment) (NativeDatabaseOrderRuntime, time.Time, error) {
		if got != confirmed {
			t.Fatal("unexpected confirmed enrollment")
		}
		return supplied, f.session.ValidUntil, nil
	}
	open := f.workload.openDatabaseOrderScope(f.cfg, &registry, func(context.Context, fenceproof.Address) (dborderbridge.ConfirmedScopeEnrollment, error) {
		return confirmed, nil
	})
	session, err := open(t.Context(), fenceproof.Address(f.scope.Address), confirmed.Binding.Generation, confirmed.Binding.Revision)
	return session.Run, err
}

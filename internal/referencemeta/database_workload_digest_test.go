// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package referencemeta

import (
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestDatabaseWorkloadBindingDigestPinsEveryCoordinate(t *testing.T) {
	cfg, q, observation := databaseScopedWorkloadTestObservation()
	binding := observation.Bindings[0]
	binding.Reference.Version = "9007199254740992"
	binding.SourceRevision = "9007199254740992"
	want, err := binding.BindingDigest()
	if err != nil || !workloaddelivery.ValidMaterialDigest(want) || !binding.ValidForScope(cfg.Vault, cfg.Mounts, q.Scope) {
		t.Fatalf("valid scoped metadata produced digest %q and error %v", want, err)
	}
	if again, err := binding.BindingDigest(); err != nil || again != want {
		t.Fatalf("same database metadata produced digest %q and error %v", again, err)
	}
	for _, test := range []struct {
		name   string
		change func(*DatabaseWorkloadBinding)
	}{
		{"environment slot", func(f *DatabaseWorkloadBinding) { f.Selector.Slot = "ANOTHER_SLOT" }},
		{"logical ID", func(f *DatabaseWorkloadBinding) { f.Selector.SourceID = "other-database" }},
		{"logical version", func(f *DatabaseWorkloadBinding) { f.Selector.Version = "other-version" }},
		{"key", func(f *DatabaseWorkloadBinding) { f.Selector.Key = "another-key" }},
		{"owner digest", func(f *DatabaseWorkloadBinding) { f.SourceDigest = "sha256:" + strings.Repeat("a", 64) }},
		{"adjacent owner revision", func(f *DatabaseWorkloadBinding) { f.SourceRevision = "9007199254740993" }},
		{"OpenBao origin", func(f *DatabaseWorkloadBinding) { f.Vault.Origin = "https://other-vault.test" }},
		{"OpenBao namespace", func(f *DatabaseWorkloadBinding) {
			f.Vault.Namespace = databaseidentity.OpenBaoNamespace(q.Scope.InstallationID, q.Scope.AccountID, q.Scope.ProjectID,
				q.Scope.ApplicationID, "ien-1123456789abcdefg")
		}},
		{"KV mount", func(f *DatabaseWorkloadBinding) {
			f.Reference.Path = "other-mount" + strings.TrimPrefix(f.Reference.Path, f.Vault.KVMount)
			f.Vault.KVMount = "other-mount"
		}},
		{"KV path", func(f *DatabaseWorkloadBinding) { f.Reference.Path += "/another" }},
		{"adjacent KV version", func(f *DatabaseWorkloadBinding) { f.Reference.Version = "9007199254740993" }},
		{"enrollment generation", func(f *DatabaseWorkloadBinding) { f.Enrollment.Generation = "5109bf52-d02b-4af5-be60-bf6cefe901ac" }},
		{"namespace ID", func(f *DatabaseWorkloadBinding) { f.Enrollment.NamespaceID = "another-ns" }},
		{"mount accessor", func(f *DatabaseWorkloadBinding) { f.Enrollment.MountAccessor = "kv_recreated" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := binding
			test.change(&changed)
			got, err := changed.BindingDigest()
			if err != nil || !workloaddelivery.ValidMaterialDigest(got) || got == want {
				t.Fatalf("changed metadata produced digest %q and error %v", got, err)
			}
		})
	}
}

func TestDatabaseWorkloadBindingDigestRejectsIncompleteAndAmbiguousFacts(t *testing.T) {
	_, _, observation := databaseScopedWorkloadTestObservation()
	for _, test := range []struct {
		name   string
		change func(*DatabaseWorkloadBinding)
	}{
		{"missing enrollment", func(f *DatabaseWorkloadBinding) { f.Enrollment = databaseidentity.OpenBaoEnrollment{} }},
		{"mount accessor from another engine", func(f *DatabaseWorkloadBinding) { f.Enrollment.MountAccessor = "database_example" }},
		{"root namespace", func(f *DatabaseWorkloadBinding) { f.Vault.Namespace = "" }},
		{"ambiguous origin", func(f *DatabaseWorkloadBinding) { f.Vault.Origin += "/" }},
		{"mismatched KV mount", func(f *DatabaseWorkloadBinding) { f.Vault.KVMount = "other-mount" }},
		{"missing slot", func(f *DatabaseWorkloadBinding) { f.Selector.Slot = "" }},
		{"invalid UTF-8 key", func(f *DatabaseWorkloadBinding) { f.Selector.Key = "key\xff" }},
		{"noncanonical revision", func(f *DatabaseWorkloadBinding) { f.SourceRevision = "07" }},
		{"noncanonical version", func(f *DatabaseWorkloadBinding) { f.Reference.Version = "+17" }},
		{"overflowing version", func(f *DatabaseWorkloadBinding) { f.Reference.Version = "9223372036854775808" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			binding := observation.Bindings[0]
			test.change(&binding)
			if got, err := binding.BindingDigest(); err == nil || got != "" {
				t.Fatalf("invalid metadata produced binding digest %q and error %v", got, err)
			}
		})
	}
}

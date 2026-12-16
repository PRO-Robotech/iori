// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/testopenbao"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

func nativeOpenBaoFixtureProfile(profile testopenbao.Profile) OpenBaoJWTProfile {
	return OpenBaoJWTProfile{
		AuthMount: profile.AuthMount, MountAccessor: profile.MountAccessor, NamespaceID: profile.NamespaceID,
		Role: profile.Role, Issuer: profile.Issuer, JWKSURL: profile.JWKSURL, JWKSCAPEM: profile.JWKSCAPEM,
		RevisionDigest: profile.RevisionDigest, Audiences: profile.Audiences, SupportedAlgorithms: profile.SupportedAlgorithms,
		TokenTTLSeconds: profile.TokenTTLSeconds, Local: profile.Local,
	}
}

// The OpenBao identity, auth profile and ACL are native. The journal, workload
// plan, placement, profile and IAM witnesses remain controlled test inputs.
func TestScopedProjectionAgainstNativeOpenBaoACL(t *testing.T) {
	fixture, synthetic := scopedProjectionFixtureForTest(t)
	pin := synthetic.slot.pin
	address := pin.Address
	const mount = "iori"
	readPath := strings.Replace(secondRulePath, "secret/iori/", mount+"/", 1)
	bao := testopenbao.Open(t, testopenbao.Config{
		KVMount: mount, Issuer: pin.FederationAudience, Audience: pin.VaultAudience, ServiceAccountID: pin.ServiceAccountID,
		Target: vaultkv.Target{AccountID: address.AccountID, ProjectID: address.ProjectID,
			ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID,
			Kind: vaultkv.KindConfig, ResourceID: "icf-00000000000000000", Version: 2},
		DataPath: readPath, Data: map[string]string{"mode": "native-projection-fixture"},
	})
	endpoint := bao.Endpoint
	profile := nativeOpenBaoFixtureProfile(bao.Profile)
	config := Config{InstallationID: synthetic.slot.key.InstallationID, Endpoint: endpoint,
		ProfileDigest: bao.ProfileDigest}
	key := ProjectionKey{InstallationID: config.InstallationID, ProfileDigest: config.ProfileDigest, SubjectID: "service_account:" + pin.ServiceAccountID}
	policyName := PolicyName(key)
	entity := bao.EntityID
	rule := vaultgrant.ACLProfile{Path: readPath, Capability: "read"}
	compile := func(rules ...vaultgrant.ACLProfile) compiledProjection {
		t.Helper()
		compiled, ok := compileProjection(Desired{Key: key, EntityID: entity, Rules: rules}, endpoint.KVMount)
		if !ok {
			t.Fatal("cannot compile exact fixture ACL")
		}
		return compiled
	}
	installed := compile(rule)
	bao.InstallPolicy(policyName, installed.policy)

	newNative := func(metadata, profileToken string) *VaultMetadataClient {
		t.Helper()
		native, err := NewVaultMetadataClient(VaultMetadataConfig{Endpoint: endpoint, RootCAs: bao.Roots(), Token: metadata,
			ProfileReadToken: profileToken, Timeout: 3 * time.Second, InstallationID: config.InstallationID,
			ProfileDigest: config.ProfileDigest, OpenBao: &profile, SubjectEntityIDs: map[string]string{key.SubjectID: entity}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(native.Close)
		return native
	}
	var native *VaultMetadataClient
	bao.WithReaderCredentials(func(metadata, profileToken string) {
		native = newNative(metadata, profileToken)
	})
	if err := native.VerifyProfile(t.Context()); err != nil {
		t.Fatalf("native OpenBao JWT profile mismatch: %v", err)
	}
	if subject, found, err := native.ReadSubject(t.Context(), key.SubjectID); err != nil || !found || subject.EntityID != entity {
		t.Fatalf("native OpenBao did not return the installed app identity: found=%t, err=%v", found, err)
	}
	fixture.journal.revision = Revision{Number: 5, Digest: installed.digest}
	fixture.expected = vaultgrant.AppliedProjection{Revision: "5", Digest: installed.digest}
	fixture.approved.Render[0].VaultDataPath = readPath
	fixture.query.Vault, fixture.query.Scope.VaultNamespace = endpoint, endpoint.Namespace
	applied, err := NewReader(config, workloadProjectionFixtureJournal{fixture.workloadProjectionFixture}, native)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := NewScopedWorkloadReader(ScopedWorkloadConfig{Slot: pin, OwnerURI: synthetic.owner.Identity,
		Applied: applied, Bindings: fixture, Witnesses: fixture, Authority: fixture})
	if err != nil {
		t.Fatal(err)
	}
	read := func(expected vaultgrant.AppliedProjection) (*workloadfederation.WorkloadProjection, error) {
		return reader.read(t.Context(), workloadobservation.VerifiedObservationOpening{}, fixture.query,
			fixture.selection, fixture.approved.DirectDelivery.SubjectTokenAudience, expected)
	}
	if got, err := read(fixture.expected); err != nil || got == nil || got.Query != fixture.query ||
		got.Expected != fixture.expected || got.Applied != fixture.expected {
		t.Fatalf("scoped read did not return the exact native ACL applied pair: %v", err)
	}
	for _, different := range []vaultgrant.AppliedProjection{
		{Revision: "6", Digest: fixture.expected.Digest}, {Revision: fixture.expected.Revision, Digest: journalTestDigest("e")},
	} {
		if got, err := read(different); got != nil || err != nil {
			t.Fatalf("scoped read accepted another applied pair: %v", err)
		}
	}
	fixture.ownerUnavailable = ScopedWorkloadAfterACL
	if got, err := read(fixture.expected); got != nil || !errors.Is(err, ErrProjectionUnavailable) ||
		len(fixture.steps) == 0 || fixture.steps[len(fixture.steps)-1] != "after-owner-IAM" {
		t.Fatalf("late IAM uncertainty did not close the read: %v, observed %v", err, fixture.steps)
	}
	fixture.ownerUnavailable = 0
	changed := compile(rule, vaultgrant.ACLProfile{Path: readPath, Capability: "create"})
	bao.WithWriterCredentials(func(metadata, profileToken string) {
		client := newNative(metadata, profileToken)
		previous, err := client.ReadPolicy(t.Context(), policyName)
		if err != nil || previous.Version != 1 || !previous.CASRequired {
			t.Fatalf("native policy seed = %+v, %v", previous, err)
		}
		expected, err := client.WritePolicy(t.Context(), previous, changed.policy)
		if err != nil || expected.Version != 2 || !expected.CASRequired {
			t.Fatalf("native reconciler could not change its managed ACL: %+v, %v", expected, err)
		}
		if _, err := client.WritePolicy(t.Context(), previous, installed.policy); !errors.Is(err, errVaultMetadataIO) {
			t.Fatalf("native OpenBao did not reject the stale policy version: %v", err)
		}
		if current, err := client.ReadPolicy(t.Context(), policyName); err != nil || current != expected {
			t.Fatalf("native reconciler readback = %+v, %v, want %+v", current, err, expected)
		}
	})
	if got, err := read(fixture.expected); got != nil || !errors.Is(err, ErrProjectionNotReady) {
		t.Fatalf("changed native policy was accepted with the old applied digest: %v", err)
	}
}

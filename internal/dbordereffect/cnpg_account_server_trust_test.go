// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestCNPGAccountServerTrustPreservesLegacyProfileAndArchive(t *testing.T) {
	cfg, renderer, draft, key := cnpgOrderPlanFixture(t)
	wantDraftDigests := [cnpgResourceCount]string{
		"sha256:a9ac6d8971ca642576f83f4b3c7a777a6a5e0ba66643c652118a6012b7a119f4",
		"sha256:802ac81498a142a38f05aa0c2cae0c7fc6b106f47114eb38150d99063f7de688",
		"sha256:7d4ab8f011d33f2f7a54417601ccb6cb4bd3b3263ac3979e43660f600502ec16",
		"sha256:f60cac74324ffe77e483067de17c5ac1e6d130f98f9c1a0425e746825befe373",
	}
	if draft.ProfileDigest != "sha256:35d3d1c3e59820e7ed14c0126bed40e8f9eabaf38f54532c1743f929fd530767" ||
		draft.DraftDigests != wantDraftDigests {
		t.Fatalf("legacy profile or draft digest changed: %s, %v", draft.ProfileDigest, draft.DraftDigests)
	}
	approval := cnpgOrderTestApproval(t, draft)
	message, err := CNPGOrderPlanApprovalMessage(approval)
	if err != nil || fmt.Sprintf("sha256:%x", sha256.Sum256(message)) != "sha256:e100672b114546ae900ec7fca4d78afaa1006ce8a31b244f29105a7295e9d581" {
		t.Fatalf("legacy signed approval bytes changed: %v", err)
	}
	writeCNPGOrderTestApproval(t, cfg, draft, approval, key)
	loaded, err := renderer.Load(t.Context(), draft.Order)
	if err != nil || loaded.ServerTrust != (CNPGAccountServerTrust{}) ||
		loaded.Descriptors[cnpgClusterIndex].PlanDigest != "sha256:bd57934a95674c0c99dbaecb70738b07cc0d01f92b03231d9ba0eccc96cf38ad" {
		t.Fatalf("legacy Cluster digest changed: %v", err)
	}
}

func TestCNPGAccountServerTrustSealsExactOrderAndTLSSecret(t *testing.T) {
	cfg, _, legacy, key := cnpgOrderPlanFixture(t)
	cfg.Profile.AccountCA = testCNPGAccountCA(cfg.Profile.Namespace)
	renderer, err := NewCNPGOrderPlanRenderer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	draft, err := renderer.draft(legacy.Order, uid(401))
	if err != nil {
		t.Fatal(err)
	}
	trust := draft.ServerTrust
	cluster := draft.MaterialTarget.ClusterName
	if cluster != legacy.MaterialTarget.ClusterName || trust.CNPGAccountCAEnrollment != cfg.Profile.AccountCA ||
		trust.ServerDNS != cluster+"-rw."+cfg.Profile.Namespace.Namespace+".svc" ||
		trust.TLSSecret != (CNPGMaterialItem{Name: cluster + "-server-tls", UID: uid(401)}) {
		t.Fatalf("unexpected dedicated server coordinates: %+v", trust)
	}
	otherOrder := draft.Order
	otherOrder.DecisionID = uid(402)
	other, err := renderer.Draft(otherOrder)
	if err != nil || other.ServerTrust.ServerDNS == trust.ServerDNS || other.ServerTrust.TLSSecret.Name == trust.TLSSecret.Name {
		t.Fatalf("different order reused server coordinates: %v", err)
	}
	foreign := draft.Order
	foreign.Key.Scope.Address.AccountID = "another-account"
	if _, err := renderer.Draft(foreign); !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatalf("account drift reached draft: %v", err)
	}
	foreignConfig := cfg
	foreignConfig.Profile.AccountCA.AccountID = foreign.Key.Scope.Address.AccountID
	if _, err := NewCNPGOrderPlanRenderer(foreignConfig); !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatalf("renderer enrolled another account's root: %v", err)
	}
	foreignConfig.Profile.Namespace.Scope = foreign.Key.Scope
	foreignTrust, err := CNPGAccountServerTrustCoordinates(foreignConfig.Profile, foreign)
	if err != nil || foreignTrust.ServerDNS == trust.ServerDNS || foreignTrust.TLSSecret.Name == trust.TLSSecret.Name {
		t.Fatalf("same namespace and request under another account reused coordinates: %v", err)
	}
	approval := cnpgOrderTestApproval(t, draft)
	approval.TLSSecretUID = trust.TLSSecret.UID
	writeCNPGOrderTestApproval(t, cfg, draft, approval, key)
	loaded, err := renderer.Load(t.Context(), draft.Order)
	if err != nil || loaded.ServerTrust != trust {
		t.Fatalf("signed archive did not pin exact server trust: %v", err)
	}
	clusterBody := loaded.Objects[cnpgClusterIndex].Object
	digest, err := CreateBodyDigest(loaded.Objects[cnpgClusterIndex].Target, clusterBody)
	if err != nil || digest != loaded.Descriptors[cnpgClusterIndex].PlanDigest ||
		!bytes.Contains(clusterBody, []byte(trust.TLSSecret.UID)) || !bytes.Contains(clusterBody, []byte(trust.RootDERSHA256)) ||
		!bytes.Contains(clusterBody, []byte(trust.CASecretWriter.UID)) || !bytes.Contains(clusterBody, []byte(trust.TLSSecretWriter.UID)) {
		t.Fatalf("native digest did not seal the exact trust coordinates: %v", err)
	}
	for _, tc := range []struct {
		name   string
		change func(*CNPGOrderPlanApproval)
	}{
		{"missing signed UID", func(a *CNPGOrderPlanApproval) { a.TLSSecretUID = "" }},
		{"changed signed UID", func(a *CNPGOrderPlanApproval) { a.TLSSecretUID = uid(404) }},
		{"changed TLS Secret writer", func(a *CNPGOrderPlanApproval) {
			amendCNPGOrderTestBody(t, a, cnpgClusterIndex, func(body map[string]any) {
				annotations := body["metadata"].(map[string]any)["annotations"].(map[string]any)
				value := annotations[cnpgAccountServerTrustAnnotation].(string)
				annotations[cnpgAccountServerTrustAnnotation] = strings.Replace(value, trust.TLSSecretWriter.UID, uid(405), 1)
			})
		}},
		{"removed trust annotation", func(a *CNPGOrderPlanApproval) {
			amendCNPGOrderTestBody(t, a, cnpgClusterIndex, func(body map[string]any) {
				delete(body["metadata"].(map[string]any), "annotations")
			})
		}},
		{"different server certificate Secret", func(a *CNPGOrderPlanApproval) {
			amendCNPGOrderTestBody(t, a, cnpgClusterIndex, func(body map[string]any) {
				body["spec"].(map[string]any)["certificates"].(map[string]any)["serverTLSSecret"] = "foreign-leaf"
			})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := approval
			tc.change(&changed)
			writeCNPGOrderTestApproval(t, cfg, draft, changed, key)
			if _, err := renderer.Load(t.Context(), draft.Order); !errors.Is(err, dborderowner.ErrDenied) {
				t.Fatalf("unqualified trust reached the native plan: %v", err)
			}
		})
	}
}

func TestCNPGAccountServerTrustRequiresExactWritersForBothSecrets(t *testing.T) {
	cfg, _, legacy, _ := cnpgOrderPlanFixture(t)
	enrollment := testCNPGAccountCA(cfg.Profile.Namespace)
	cfg.Profile.AccountCA = enrollment
	valid, err := NewCNPGOrderPlanRenderer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	draft, err := valid.draft(legacy.Order, uid(406))
	if err != nil {
		t.Fatal(err)
	}
	for _, writer := range []*WriterIdentity{&cfg.Profile.AccountCA.CASecretWriter, &cfg.Profile.AccountCA.TLSSecretWriter} {
		original := *writer
		for _, invalid := range []WriterIdentity{{}, {Username: original.Username}, {Username: "issuer", UID: original.UID}} {
			*writer = invalid
			if _, err := NewCNPGOrderPlanRenderer(cfg); !errors.Is(err, dborderowner.ErrInvalid) {
				t.Fatalf("profile accepted an incomplete PKI Secret writer: %v", err)
			}
		}
		*writer = original
	}
	cfg.Profile.AccountCA.TLSSecretWriter = enrollment.CASecretWriter
	singleWriter, err := NewCNPGOrderPlanRenderer(cfg)
	if err != nil {
		t.Fatalf("one exact writer can publish both Secrets: %v", err)
	}
	changed, err := singleWriter.draft(legacy.Order, uid(406))
	if err != nil || changed.ProfileDigest == draft.ProfileDigest || changed.DraftDigests[cnpgClusterIndex] == draft.DraftDigests[cnpgClusterIndex] {
		t.Fatalf("changing the pinned writer did not update the profile and Cluster digests: %v", err)
	}
}

func testCNPGAccountCA(namespace NamespaceTarget) CNPGAccountCAEnrollment {
	return CNPGAccountCAEnrollment{
		AccountID: namespace.Scope.Address.AccountID, RootDERSHA256: domainDigest("fixture", []byte("account root DER")),
		CASecret:        CNPGMaterialItem{Name: "account-server-ca", UID: uid(395)},
		CASecretWriter:  WriterIdentity{Username: "system:serviceaccount:pki:root-publisher", UID: uid(396)},
		TLSSecretWriter: WriterIdentity{Username: "system:serviceaccount:cert-manager:issuer", UID: uid(397)},
	}
}

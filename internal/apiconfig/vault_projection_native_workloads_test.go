// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"testing"

	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
)

func TestScanNativeWorkloadsKeepsAllEnvironmentsOnOneCurrentKey(t *testing.T) {
	const subject = "service_account:sva00000000000000001"
	const client = "soc00000000000000001"
	first := vaultgrant.NativeWorkloadCandidate{Identity: vaultgrant.RuntimeBindingIdentity{
		ClusterID: "cluster", AccountID: "account", ProjectID: "project", ApplicationID: "app",
		EnvironmentID: "env-a", SubjectID: subject, ClientID: client, NamespaceUID: "ns", ServiceAccountUID: "sa",
	}}
	second := first
	second.Identity.EnvironmentID = "env-b"
	rpcError := errors.New(`POST https://fixture.invalid/candidates?after=fixture-id: Authorization: Bearer fixture-token; body={"fixture":"response"}`)
	for _, tc := range []struct {
		name       string
		edit       func(*vaultgrant.NativeWorkloadCandidate)
		lateError  bool
		credential map[string]string
		failure    bool
	}{
		{name: "one application in two environments"},
		{name: "rotating key cannot yield a partial ACL", failure: true, edit: func(row *vaultgrant.NativeWorkloadCandidate) {
			row.Identity.ClientID = "soc00000000000000002"
		}},
		{name: "service account was recreated", failure: true, edit: func(row *vaultgrant.NativeWorkloadCandidate) {
			row.Identity.ServiceAccountUID = "replacement"
		}},
		{name: "foreign cluster", failure: true, edit: func(row *vaultgrant.NativeWorkloadCandidate) {
			row.Identity.ClusterID = "another-cluster"
		}},
		{name: "workload cannot replace an actor policy", failure: true, credential: map[string]string{subject: "entity-id"}},
		{name: "unavailable next page", failure: true, lateError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := second
			if tc.edit != nil {
				tc.edit(&row)
			}
			calls := 0
			source := nativeCatalogReadFunc(func(_ context.Context, cursor string) (vaultgrant.NativeWorkloadPage, error) {
				calls++
				switch cursor {
				case "":
					return vaultgrant.NativeWorkloadPage{
						Candidates: []vaultgrant.NativeWorkloadCandidate{first, row}, NextProjectID: "project",
					}, nil
				case "project":
					if tc.lateError {
						return vaultgrant.NativeWorkloadPage{}, rpcError
					}
					return vaultgrant.NativeWorkloadPage{}, nil
				default:
					t.Fatalf("unexpected project scan position %q", cursor)
					return vaultgrant.NativeWorkloadPage{}, nil
				}
			})
			scan, err := scanNativeWorkloads(t.Context(), source, "cluster", tc.credential)
			workloads, selected := scan.candidates, scan.clients
			if tc.failure {
				if !errors.Is(err, vaultprojection.ErrProjectionUnavailable) || workloads != nil || selected != nil || scan.memberships != nil {
					t.Fatalf("a partial page became available for a write: %v %v %v", workloads, selected, err)
				}
				if tc.lateError && (err.Error() != "read native workload candidates via Iori API: unavailable" || errors.Is(err, rpcError)) {
					t.Fatalf("candidate read reported the wrong stage or exposed the RPC error: %v", err)
				}
				return
			}
			if err != nil || calls != 2 || len(workloads) != 2 || len(selected) != 1 || selected[subject] != client {
				t.Fatalf("lost workload environments or changed their client: %v %v %v", workloads, selected, err)
			}
		})
	}
}

type nativeCatalogReadFunc func(context.Context, string) (vaultgrant.NativeWorkloadPage, error)

func (f nativeCatalogReadFunc) ReadNativeWorkloads(ctx context.Context, position string) (vaultgrant.NativeWorkloadPage, error) {
	return f(ctx, position)
}

func TestScanNativeWorkloadsSkipsAllEnvironmentsOfAnUncertainApplication(t *testing.T) {
	unavailable := vaultgrant.NativeWorkloadApplication{AccountID: "account", ProjectID: "project", ApplicationID: "blocked"}
	first := vaultgrant.NativeWorkloadCandidate{Identity: vaultgrant.RuntimeBindingIdentity{
		ClusterID: "cluster", AccountID: "account", ProjectID: "project", ApplicationID: "blocked", SubjectID: "blocked-subject", ClientID: "blocked-key",
	}}
	second := first
	second.Identity.ApplicationID, second.Identity.SubjectID, second.Identity.ClientID = "ready", "ready-subject", "ready-key"
	reader := nativeCatalogReadFunc(func(context.Context, string) (vaultgrant.NativeWorkloadPage, error) {
		return vaultgrant.NativeWorkloadPage{
			Candidates: []vaultgrant.NativeWorkloadCandidate{first, second}, UnavailableApplications: []vaultgrant.NativeWorkloadApplication{unavailable},
		}, nil
	})
	scan, err := scanNativeWorkloads(t.Context(), reader, "cluster", nil)
	workloads, clients := scan.candidates, scan.clients
	if err != nil || len(workloads) != 1 || workloads[0] != second || len(clients) != 1 || clients["ready-subject"] != "ready-key" {
		t.Fatalf("uncertain subject affected unrelated workload policy: %+v %+v %v", workloads, clients, err)
	}
}

func TestNativeWorkloadMembershipRejectsStaleOrIncompleteApplicationPolicy(t *testing.T) {
	base := vaultgrant.NativeWorkloadCandidate{Identity: vaultgrant.RuntimeBindingIdentity{
		AccountID: "account", ProjectID: "project", ApplicationID: "app", EnvironmentID: "env-one",
		SubjectID: "subject", ServiceAccountUID: "original-service-account",
	}, Generation: 2, Revision: 3}
	other := base
	other.Identity.EnvironmentID = "env-two"
	membership := nativeWorkloadMembership{cursor: "after", candidates: []vaultgrant.NativeWorkloadCandidate{base}}
	for _, tc := range []struct {
		name  string
		edit  func(*vaultgrant.NativeWorkloadPage)
		stale bool
	}{
		{name: "same active membership"},
		{name: "added environment", stale: true, edit: func(p *vaultgrant.NativeWorkloadPage) { p.Candidates = append(p.Candidates, other) }},
		{name: "removed environment", stale: true, edit: func(p *vaultgrant.NativeWorkloadPage) { p.Candidates = nil }},
		{name: "recreated service account", stale: true, edit: func(p *vaultgrant.NativeWorkloadPage) {
			p.Candidates[0].Identity.ServiceAccountUID = "replacement-service-account"
		}},
		{name: "another environment could not be verified", stale: true, edit: func(p *vaultgrant.NativeWorkloadPage) {
			p.UnavailableApplications = []vaultgrant.NativeWorkloadApplication{{AccountID: "account", ProjectID: "project", ApplicationID: "app"}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			page := vaultgrant.NativeWorkloadPage{Candidates: []vaultgrant.NativeWorkloadCandidate{base}}
			if tc.edit != nil {
				tc.edit(&page)
			}
			reader := nativeCatalogReadFunc(func(_ context.Context, cursor string) (vaultgrant.NativeWorkloadPage, error) {
				if cursor != membership.cursor {
					t.Fatalf("wrong Project page scope %q", cursor)
				}
				return page, nil
			})
			if err := membership.verify(t.Context(), reader, base.Identity.SubjectID); (err != nil) != tc.stale {
				t.Fatalf("membership verdict = %v, stale = %t", err, tc.stale)
			}
		})
	}
}

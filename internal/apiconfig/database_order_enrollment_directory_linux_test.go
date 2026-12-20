//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/sha256"
	"net/http"
	"testing"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
)

func TestDatabaseEnrollmentMethodsAreOffTheControllerDirectory(t *testing.T) {
	f := newNativeProviderSourceFixture(t)
	sessions, err := newActiveDatabaseWriterSessions(f.session.Scope.InstallationID)
	if err != nil {
		t.Fatal(err)
	}
	cfg, transport, _, _, _ := publicationDirectoryTLS(t, f, sessions)
	cfg.PublicationPeer.UseActiveAssignment = true
	cfg.PublicationPeer.Address = fenceproof.Address{}
	server, err := OpenNativeDatabaseInstallationDirectory(cfg)
	if err != nil {
		t.Fatal(err)
	}
	transport.Origin = assignmentAdmissionProviderTestServe(t, server).URL
	transport.PeerSPKISHA256 = sha256.Sum256(server.TLSConfig.Certificates[0].Leaf.RawSubjectPublicKeyInfo)
	for _, path := range []string{
		kindidentity.BaoDatabaseControllerWorkPath, kindidentity.BaoDatabaseEnrollmentConfirmationPath,
		kindidentity.BaoDatabaseEnrollmentReportPath,
	} {
		body, status, err := publicationRawClient(t, transport, path).PostStatus(t.Context(), []byte("{}"))
		if err != nil || status != http.StatusForbidden || len(body) != 0 {
			t.Fatalf("removed path %s returned %d, %v", path, status, err)
		}
	}
}

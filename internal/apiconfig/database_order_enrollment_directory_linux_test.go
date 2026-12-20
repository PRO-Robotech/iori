//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/sha256"
	"net/http"
	"testing"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
)

func TestDatabaseEnrollmentMethodsAreOffTheControllerDirectory(t *testing.T) {
	f := newNativeProviderSourceFixture(t)
	sessions, err := newActiveDatabaseWriterSessions(f.session.Scope.InstallationID)
	if err != nil {
		t.Fatal(err)
	}
	cfg, platform, metadata, _, _ := publicationDirectoryTLS(t, f, sessions)
	cfg.PublicationPeer.UseActiveAssignment = true
	cfg.PublicationPeer.Address = fenceproof.Address{}
	server, err := OpenNativeDatabaseInstallationDirectory(cfg)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := assignmentAdmissionProviderTestServe(t, server).URL
	platform.Origin, metadata.Origin = endpoint, endpoint
	platform.PeerSPKISHA256 = sha256.Sum256(server.TLSConfig.Certificates[0].Leaf.RawSubjectPublicKeyInfo)
	for _, path := range []string{
		kindidentity.BaoDatabaseControllerWorkPath, kindidentity.BaoDatabaseEnrollmentConfirmationPath,
		kindidentity.BaoDatabaseEnrollmentReportPath, kindidentity.BaoDatabasePublicationActivationPath,
		kindidentity.BaoDatabaseInitialBindingPath, dborderbridge.NativePublicationConfirmationPath, kindidentity.DatabasePublicationCurrentPath,
	} {
		body, status, err := publicationRawClient(t, platform, path).PostStatus(t.Context(), []byte("{}"))
		if err == nil || status != 0 || len(body) != 0 {
			t.Fatalf("removed path %s still accepted the OpenBao peer: %d, %v", path, status, err)
		}
		body, status, err = publicationRawClient(t, metadata, path).PostStatus(t.Context(), []byte("{}"))
		if err != nil || status != http.StatusNotFound || len(body) != 0 {
			t.Fatalf("removed path %s returned %d, %v", path, status, err)
		}
	}
}

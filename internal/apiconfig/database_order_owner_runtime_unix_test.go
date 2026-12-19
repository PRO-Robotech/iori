//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/tls"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
)

func TestDatabaseOrderRuntimeBindsWriterToServerTLSAdmission(t *testing.T) {
	now := time.Now()
	ca := newProjectionTestCA(t, "database admission fixture", 1, now, nil)
	cert, key := writeAdmissionTestPair(t, protectedFixtureDir(t), ca, 2, now)
	config := NativeDatabaseOrderRuntime{Admission: ControllerListener{
		Address: ":9444", CertificateFile: cert, KeyFile: key,
	}}
	writer := dbordereffect.WriterIdentity{
		Username: "system:serviceaccount:db-infra:effect-writer", UID: "00000000-0000-4000-8000-000000000002",
	}
	config.Owner.CNPG.Writer.Writer = writer
	if _, err := databaseOrderAdmissionListener(&config, nil); err == nil {
		t.Fatal("server-TLS admission opened with a mismatched writer")
	}
	config.Owner.CNPG.Admission.Writer = writer
	server, err := databaseOrderAdmissionListener(&config, nil)
	if err != nil {
		t.Fatal(err)
	}
	if server.TLSConfig.ClientAuth != tls.NoClientCert || server.TLSConfig.ClientCAs != nil ||
		server.TLSConfig.VerifyConnection != nil || server.TLSConfig.GetCertificate == nil {
		t.Fatal("database order admission must only serve its TLS certificate")
	}
	if _, err := databaseOrderAdmissionListener(&config, nil); err == nil {
		t.Fatal("database order runtime replaced a live dispatch binding")
	}
}

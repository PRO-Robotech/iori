//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"fmt"
	"testing"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestAssignmentDatabaseQualificationSQLPinsCertificateAndEnrolledUser(t *testing.T) {
	authority := newDatabaseReferenceTestAuthority(t)
	const commonName = "iori_cnpg_qualification"
	client := authority.credential(t, commonName, 61, "")
	dsn := fmt.Sprintf("postgresql://%s@postgresql.fixture/iori?sslmode=verify-full&sslcert=%s&sslkey=%s",
		qualificationConnectionUser, client.CertificateFile, client.KeyFile)
	database := Database{CAFile: authority.ca, DSNFile: writeFile(t, authority.dir, "qualification.dsn", []byte(dsn), 0600)}
	base, err := database.Load()
	if err != nil {
		t.Fatal(err)
	}
	if leaf := qualificationConnectionLeaf(base, qualificationConnectionUser); leaf == nil || leaf.Subject.CommonName != commonName {
		t.Fatal("qualification did not load its dedicated certificate-only material")
	}
	login := dborderowner.ScopeLogin{Name: "iori_dbo_q_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", OID: 42}
	scoped := pinQualificationLogin(base, login)
	if scoped.ConnConfig.User != login.Name || scoped.AfterConnect == nil || scoped.MaxConns != 1 ||
		scoped.ConnConfig.Password != "" || base.ConnConfig.User != qualificationConnectionUser || base.AfterConnect != nil {
		t.Fatal("scope resolver did not isolate the connection, login and after-connect pin")
	}
	for _, test := range []struct {
		name string
		user string
		pass string
		host string
	}{
		{name: "writer credentials", user: "iori_dbo_w_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", host: base.ConnConfig.Host},
		{name: "password authentication", user: qualificationConnectionUser, pass: "fixture-password", host: base.ConnConfig.Host},
		{name: "different host", user: qualificationConnectionUser, host: "other.fixture"},
	} {
		t.Run(test.name, func(t *testing.T) {
			wrong := base.Copy()
			wrong.ConnConfig.User, wrong.ConnConfig.Password, wrong.ConnConfig.Host = test.user, test.pass, test.host
			if qualificationConnectionLeaf(wrong, qualificationConnectionUser) != nil {
				t.Fatal("accepted a connection outside the configured certificate and login contract")
			}
		})
	}
}

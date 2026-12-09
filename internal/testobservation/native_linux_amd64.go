// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

//go:build linux && amd64

// Package testobservation открывает нативный журнал для сквозных тестов.
package testobservation

import (
	"crypto/sha256"
	"fmt"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/testetcd"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

type Fixture struct {
	Journal   *walauthority.EtcdObservationJournal
	Authority [sha256.Size]byte
}

// Open открывает журнал установленного владельца под отдельным mTLS-писателем.
func Open(t *testing.T, installation string, slots uint8) *Fixture {
	t.Helper()
	cluster := testetcd.StartObservation(t, installation)
	config := cluster.Writer(0, 1, 2)
	writer := walauthority.EtcdConfig{InstallationID: config.InstallationID, Key: config.Key, ClusterID: config.ClusterID,
		RootCAs: config.RootCAs, ClientCertificate: config.ClientCertificate, Timeout: config.Timeout}
	for _, endpoint := range config.Endpoints {
		writer.Endpoints = append(writer.Endpoints, walauthority.EtcdEndpoint(endpoint))
	}
	journal, err := walauthority.NewEtcdObservationJournal(writer, cluster.ObservationPrefix(), slots)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = journal.Close() })
	cluster.PutAdmission(t, fmt.Appendf(nil, fixtureAdmission, installation))

	// Начало в отдельном разделе подтверждает реальную привязку окна к WAL.
	epoch, err := journal.ReadEpoch(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	opening := walauthority.ObservationOpening{
		Partition:   sha256.Sum256([]byte("testobservation/authority/" + t.Name())),
		ScopeDigest: sha256.Sum256([]byte("testobservation/authority-probe")),
		Steps:       1,
		Deadline:    time.Now().UTC().Truncate(time.Millisecond).Add(3 * time.Second),
	}
	window, err := journal.Begin(t.Context(), opening, epoch)
	if err != nil {
		t.Fatal(err)
	}
	return &Fixture{Journal: journal, Authority: window.Authority}
}

const fixtureAdmission = `{"version":1,"installationId":%q,"generation":"23","active":true,
 "primary":{"nodeName":"primary-eu-east","systemIdentifier":"17883400170142569411","timeline":"0000000A",
 "serverAddress":"10.1.2.3","recovery":false,"synchronousStandbyNames":"FIRST 1 (\"remote-west\")","fsync":true,"fullPageWrites":true},
 "primaryPeerIdentity":"primary-eu-east-credential",
 "standby":{"applicationName":"remote-west","channel":"remote-eu-west-stream","peerIdentity":"remote-west-credential","remote":true}}`

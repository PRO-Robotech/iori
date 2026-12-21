//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

func TestCNPGProjectionPinRequiresInstalledPublicFile(t *testing.T) {
	cnpg := &AssignmentDatabaseCNPG{}
	cnpg.file.Mode = assignmentCNPGPublishedMode
	cnpg.file.Kubernetes.ManagedQualification = true
	profile := cnpgKindQualificationEndpoint{
		Owner:              ReadOwner{Origin: cnpgKindWriterFenceOrigin, PeerURI: cnpgKindWriterFenceServer},
		PeerSPKISHA256File: cnpgKindProjectionPinFile,
	}
	lookup, err := profile.projectionPinReader(cnpg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if pin, err := lookup(ctx); pin != "" || !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("accepted a pin for a canceled call: %q, %v", pin, err)
	}
	for _, tc := range []struct {
		name string
		edit func(*cnpgKindQualificationEndpoint)
	}{
		{"missing file", func(p *cnpgKindQualificationEndpoint) { p.PeerSPKISHA256File = "" }},
		{"unrelated public pin", func(p *cnpgKindQualificationEndpoint) {
			p.PeerSPKISHA256File = "/var/run/iori/database-workload/iori-proxy-server.spki.sha256"
		}},
		{"wrong peer URI", func(p *cnpgKindQualificationEndpoint) { p.Owner.PeerURI = cnpgKindReaderServerURI }},
		{"wrong endpoint", func(p *cnpgKindQualificationEndpoint) { p.Owner.Origin = cnpgKindReaderOrigin }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := profile
			tc.edit(&p)
			if lookup, err := p.projectionPinReader(cnpg); lookup != nil || !errors.Is(err, dborderowner.ErrInvalid) {
				t.Fatalf("accepted a different central projection profile: %v", err)
			}
		})
	}
	cnpg.file.Kubernetes.ManagedQualification = false
	if lookup, err := profile.projectionPinReader(cnpg); lookup != nil || !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatalf("accepted the central projection outside managed qualification: %v", err)
	}
	cnpg.file.Kubernetes.ManagedQualification = true
	cnpg.file.Mode = assignmentCNPGNativeMode
	if lookup, err := profile.projectionPinReader(cnpg); lookup != nil || !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatalf("accepted the central projection for a native profile: %v", err)
	}
}

func TestCNPGMigrationProjectionChecksThePinForEachRequest(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca, key := writeTLSFiles(t, dir)
	verifier := effectTestCertificate(t, dir, ca, key, "verifier", cnpgKindCaptureCaller, x509.ExtKeyUsageClientAuth, 2)
	first, next, reserved := strings.Repeat("1a", 32), strings.Repeat("2b", 32), strings.Repeat("3c", 32)
	reservedPin, _ := canonicalPublicPin(reserved, false)
	projected := first
	var lookupErr error
	projection := cnpgKindMigrationProjection{
		owner:  ReadOwner{Origin: cnpgKindWriterFenceOrigin, PeerURI: cnpgKindWriterFenceServer, TLS: verifier},
		caller: cnpgKindCaptureCaller, reserved: [][sha256.Size]byte{reservedPin},
		lookup:  func(context.Context) (string, error) { return projected, lookupErr },
		clients: make(map[string]*ownerhttp.Client),
	}
	ctx := t.Context()
	open := func() (*ownerhttp.Client, string, error) {
		return projection.open(ctx, kindidentity.DatabaseMigrationPublicationReadPath, kindidentity.DatabasePublicationReadLimit)
	}
	client, firstRequest, err := open()
	if err != nil || firstRequest != first {
		t.Fatalf("could not open the installed pin: %s, %v", firstRequest, err)
	}
	if err := projection.confirm(ctx, firstRequest); err != nil {
		t.Fatal(err)
	}
	if cached, pin, err := open(); err != nil || cached != client || pin != firstRequest {
		t.Fatalf("did not reuse the client for the same pin: %s, %v", pin, err)
	}
	projected = next
	rotated, nextRequest, err := open()
	if err != nil || rotated == client || nextRequest != next {
		t.Fatalf("did not open the rotated pin: %s, %v", nextRequest, err)
	}
	if err := projection.confirm(ctx, firstRequest); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("accepted a request under the previous pin after rotation: %v", err)
	}
	if err := projection.confirm(ctx, nextRequest); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{"", strings.ToUpper(next), strings.Repeat("0", 64), reserved} {
		projected = invalid
		if client, _, err := open(); client != nil || !errors.Is(err, dborderowner.ErrDenied) {
			t.Errorf("used a cached client for invalid pin %q: %v", invalid, err)
		}
	}
	projected, lookupErr = next, dborderowner.ErrUnavailable
	if client, _, err := open(); client != nil || !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Errorf("used a cached client while publication was unavailable: %v", err)
	}
	if err := projection.confirm(ctx, nextRequest); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Errorf("accepted the response while publication was unavailable: %v", err)
	}
}

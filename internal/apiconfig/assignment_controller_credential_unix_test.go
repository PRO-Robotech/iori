//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/ioricred"
	"github.com/PRO-Robotech/iori/internal/kanameauthority"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

func TestAssignmentControllerCredentialBindsIdentityAndPrivateKey(t *testing.T) {
	directory := protectedFixtureDir(t)
	ca, _ := writeTLSFiles(t, directory)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(public)
	receipt := kubeobserve.ControllerEnrollmentReceipt{
		Version: 1, InstallationID: "installation", KeyExpiresAt: time.Now().UTC().Add(time.Hour),
		SPKISHA256: hex.EncodeToString(pin[:]),
		Profile: kanameauthority.ControllerCredentialProfile{
			Issuer: "https://kaname.example", Audience: "https://iori-private.example",
			ServiceAccountID: "sva0123456789abcdefg", AccountID: "acc0123456789abcdefg",
			PeerURI: "spiffe://iori.example/ns/prt-iori/sa/controller", ClientID: "soc0123456789abcdefg",
		},
	}
	raw, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	receiptPath := writeFile(t, directory, "controller-receipt.json", raw, 0400)
	keyPath := writeFile(t, directory, "controller-key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}), 0400)
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuerPublic, err := x509.MarshalPKIXPublicKey(issuerKey.Public())
	if err != nil {
		t.Fatal(err)
	}
	tokenPath := writeFile(t, directory, "kaname-key.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: issuerPublic}), 0400)
	profile := receipt.Profile
	cfg := assignmentControllerIori{
		ControllerID: profile.ServiceAccountID, AccountID: profile.AccountID, PrivateAudience: profile.Audience,
		EnrolledCredential: &assignmentControllerCredential{
			ReceiptFile: receiptPath, PrivateKeyFile: keyPath,
			Issuance:    controllerHTTPSPeer{Origin: profile.Issuer, CAFile: ca, SPKISHA256: receipt.SPKISHA256},
			TokenKeys:   []ioricred.KeyConfig{{ID: "kaname-fixture-key", Algorithm: "ES256", PEMFile: tokenPath}},
			MaxTokenTTL: Duration(time.Minute),
		},
	}
	credential, closeCredential, err := cfg.openCredential(receipt.InstallationID, profile.PeerURI)
	if err != nil || credential == nil || closeCredential == nil {
		t.Fatalf("valid installed credential did not load: %v", err)
	}
	closeCredential()
	for _, test := range []struct {
		installation, peer string
		update             func(*assignmentControllerIori)
	}{
		{"foreign-installation", profile.PeerURI, nil},
		{receipt.InstallationID, "spiffe://iori.example/foreign", nil},
		{receipt.InstallationID, profile.PeerURI, func(c *assignmentControllerIori) { c.AccountID = "other" }},
		{receipt.InstallationID, profile.PeerURI, func(c *assignmentControllerIori) { c.ControllerID = "other" }},
		{receipt.InstallationID, profile.PeerURI, func(c *assignmentControllerIori) { c.PrivateAudience = "public" }},
		{receipt.InstallationID, profile.PeerURI, func(c *assignmentControllerIori) { c.BearerFile = filepath.Join(directory, "bearer") }},
	} {
		c := cfg
		if test.update != nil {
			test.update(&c)
		}
		if _, closeCredential, err := c.openCredential(test.installation, test.peer); err == nil {
			closeCredential()
			t.Fatal("incorrect credential binding accepted")
		}
	}
	replacement, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := x509.MarshalPKCS8PrivateKey(replacement)
	if err != nil {
		t.Fatal(err)
	}
	cfg.EnrolledCredential.PrivateKeyFile = writeFile(t, directory, "replacement-key.pem",
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: other}), 0400)
	if _, closeCredential, err := cfg.openCredential(receipt.InstallationID, profile.PeerURI); err == nil {
		closeCredential()
		t.Fatal("substituted private key accepted")
	}
}

func TestAssignmentControllerCredentialRefreshIsSharedAndCancelable(t *testing.T) {
	var exchanges atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	get := reuseControllerAccessToken(func(ctx context.Context) (kanameauthority.ControllerAccessToken, error) {
		if exchanges.Add(1) == 1 {
			close(started)
		}
		select {
		case <-ctx.Done():
			return kanameauthority.ControllerAccessToken{}, ctx.Err()
		case <-release:
			return kanameauthority.ControllerAccessToken{Bearer: "verified-bearer", ExpiresAt: time.Now().Add(time.Minute)}, nil
		}
	}, time.Second)
	result := make(chan error, 1)
	go func() {
		_, err := get(t.Context())
		result <- err
	}()
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("refresh did not begin")
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := get(cancelled); !errors.Is(err, context.Canceled) {
		t.Fatalf("waiting credential read did not honor cancellation: %v", err)
	}
	close(release)
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	if bearer, err := get(t.Context()); err != nil || bearer != "verified-bearer" || exchanges.Load() != 1 {
		t.Fatalf("read and report transports did not share token refresh: %v", err)
	}
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package envwithdrawal

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
)

func TestWithdrawalProofBindsPurposeAndExpiry(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	target := Target{Installation: "test-installation", ID: ids.NewID("ior"), Account: ids.NewID("acc"),
		Project: ids.NewID("prj"), Application: "iap-00000000000000001", Environment: "ien-00000000000000001",
		Subject: "user:" + ids.NewID("usr"), Revision: 2, Generation: 1, RegisteredAt: now.Add(-time.Minute)}
	permit, err := Sign(private, Intent, target, time.Time{}, now)
	if err != nil {
		t.Fatal(err)
	}
	read, err := Verify(public, Intent, permit, now)
	if err != nil || read.Target != target || !read.Deadline.Equal(now.Add(Lifetime)) || !read.WithdrawnAt.IsZero() {
		t.Fatalf("invalid intent round trip: %+v %v", read, err)
	}
	if _, err := Verify(public, Receipt, permit, now); err == nil {
		t.Fatal("intent verified as an authoritative receipt")
	}
	if _, err := Verify(public, Intent, permit, now.Add(Lifetime)); err == nil {
		t.Fatal("accepted an expired permit")
	}
	receipt, err := Sign(private, Receipt, target, now, now)
	if err != nil {
		t.Fatal(err)
	}
	foreign, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(foreign, Receipt, receipt, now); err == nil {
		t.Fatal("accepted an unpinned signer")
	}
}

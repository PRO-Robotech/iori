//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

func TestManagedHTTPSReceiptsUseEnrolledVolumeForEveryOperation(t *testing.T) {
	volume := t.TempDir()
	if err := os.Chmod(volume, 0770); err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(volume, "journal")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenManagedHTTPSReceipts(directory); !errors.Is(err, ErrManagedHTTPSReceipt) {
		t.Fatalf("unenrolled writable parent: %v", err)
	}
	var lost bool
	var dirs []*os.File
	open := func(path string) (*os.File, error) {
		if lost || path != directory {
			return nil, trustedfile.ErrUnsafe
		}
		dir, err := trustedfile.OpenJournalVolume(volume, false)
		if err == nil {
			dirs = append(dirs, dir)
		}
		return dir, err
	}
	receipts, err := OpenManagedHTTPSReceiptsAt(directory, open)
	if err != nil {
		t.Fatal(err)
	}
	const key = "iori-route"
	release, err := receipts.lock(key)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if _, err := receipts.lock(key); !errors.Is(err, ErrManagedHTTPSReceipt) {
		t.Fatalf("concurrent lock: %v", err)
	}
	if current, err := receipts.load(key); err != nil || current != nil {
		t.Fatalf("missing receipt: %v %v", current, err)
	}
	digest := "sha256:" + strings.Repeat("a", 64)
	_, target := managedHTTPSFixtureInputs()
	receipt := &managedHTTPSReceipt{Schema: 2, Address: target.Address, Binding: digest, Version: ManagedHTTPSRevision{Generation: 1, Revision: 1, TargetsDigest: digest}, ManifestHash: digest, IssuerUID: routeReferenceTestUID(1), Resources: map[string]managedHTTPSClaim{}}
	if err := receipts.save(key, receipt); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenManagedHTTPSReceiptsAt(directory, open)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := reopened.load(key); err != nil || !reflect.DeepEqual(got, receipt) {
		t.Fatalf("reopen: %v %v", got, err)
	}
	if err := os.Symlink(key+".https.json", filepath.Join(directory, "linked.https.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.load("linked"); !errors.Is(err, ErrManagedHTTPSReceipt) {
		t.Fatalf("linked receipt: %v", err)
	}
	if _, err := reopened.load("../sibling"); !errors.Is(err, ErrManagedHTTPSReceipt) {
		t.Fatalf("outside journal: %v", err)
	}
	for _, dir := range dirs {
		if _, err := dir.Stat(); !errors.Is(err, os.ErrClosed) {
			t.Fatalf("journal descriptor not closed after operation: %v", err)
		}
	}
	lost = true
	if _, err := reopened.lock("another"); !errors.Is(err, ErrManagedHTTPSReceipt) {
		t.Fatalf("lock without journal: %v", err)
	}
	if _, err := reopened.load(key); !errors.Is(err, ErrManagedHTTPSReceipt) {
		t.Fatalf("load without journal: %v", err)
	}
	if err := reopened.save(key, receipt); !errors.Is(err, ErrManagedHTTPSReceipt) {
		t.Fatalf("save without journal: %v", err)
	}
}

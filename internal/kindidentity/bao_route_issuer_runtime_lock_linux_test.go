// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import "testing"

func TestManagedHTTPSIssuerReadinessTracksTheLiveLockOwner(t *testing.T) {
	volume := t.TempDir()
	journal, err := OpenManagedHTTPSIssuerJournal("", volume, true)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	probe, err := OpenManagedHTTPSIssuerJournal("", volume, false)
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	owner := &ManagedHTTPSIssuerOwner{journal: journal}
	if err := ManagedHTTPSIssuerReconcilerReady(probe); err == nil {
		t.Fatal("issuer was ready before acquiring its local journal")
	}
	release, err := owner.LockReconciler()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(release)
	if err := ManagedHTTPSIssuerReconcilerReady(probe); err != nil {
		t.Fatalf("active lock owner was not ready: %v", err)
	}
	if duplicate, err := owner.LockReconciler(); err == nil {
		duplicate()
		t.Fatal("another reconciler acquired the same journal")
	}
	release()
	if err := ManagedHTTPSIssuerReconcilerReady(probe); err == nil {
		t.Fatal("stale lock file reported readiness")
	}
	restarted, err := owner.LockReconciler()
	if err != nil {
		t.Fatalf("issuer could not recover its existing readiness file: %v", err)
	}
	defer restarted()
	if err := ManagedHTTPSIssuerReconcilerReady(probe); err != nil {
		t.Fatalf("restarted reconciler was not ready: %v", err)
	}
}

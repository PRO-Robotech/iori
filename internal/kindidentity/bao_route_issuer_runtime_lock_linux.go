// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"os"

	"golang.org/x/sys/unix"
)

const managedHTTPSIssuerRuntimeLock = ".issuer-reconciler.lock"

// LockReconciler gives the installed issuer a single running owner for its
// persistent journal. The readiness command only observes this lock.
func (o *ManagedHTTPSIssuerOwner) LockReconciler() (func(), error) {
	fd, err := openManagedHTTPSIssuerLock(o.journal, managedHTTPSIssuerRuntimeLock, unix.O_RDWR|unix.O_CREAT)
	if err != nil {
		return nil, err
	}
	lock := unix.Flock_t{Type: unix.F_WRLCK, Whence: unix.SEEK_SET}
	if err := unix.FcntlFlock(uintptr(fd), unix.F_OFD_SETLK, &lock); err != nil {
		_ = unix.Close(fd)
		return nil, errRouteIssuerState
	}
	file := os.NewFile(uintptr(fd), managedHTTPSIssuerRuntimeLock)
	return func() { _ = file.Close() }, nil
}

// ManagedHTTPSIssuerReconcilerReady needs no Iori or Kubernetes connectivity.
// An old lock file alone carries no readiness across a process restart.
func ManagedHTTPSIssuerReconcilerReady(journal *ManagedHTTPSIssuerJournal) error {
	fd, err := openManagedHTTPSIssuerLock(journal, managedHTTPSIssuerRuntimeLock, unix.O_RDONLY)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	lock := unix.Flock_t{Type: unix.F_RDLCK, Whence: unix.SEEK_SET}
	if err := unix.FcntlFlock(uintptr(fd), unix.F_OFD_GETLK, &lock); err != nil || lock.Type != unix.F_WRLCK || lock.Pid != -1 {
		return errRouteIssuerState
	}
	return nil
}

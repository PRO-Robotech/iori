// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"slices"

	"golang.org/x/sys/unix"

	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const installName = "iori-launch"

func runInstaller(args []string, install func() error, prepare func(string, bool) error) error {
	if len(args) == 1 && args[0] == "--install" {
		return install()
	}
	durableJob := len(args) == 5
	if len(args) < 4 || !workloaddelivery.ValidMaterialDigest(args[3]) ||
		!slices.Equal(args, workloaddelivery.InstallPrepareArgs(args[3], durableJob)) {
		return errDeliveryConfig
	}
	// A failed attempt can leave an installed binary. Verify it again on retry
	// and always repeat authorization before accepting any prepared values.
	if err := install(); err != nil {
		return err
	}
	return prepare(args[3], durableJob)
}

func installSelf() error {
	binary, err := os.Open("/proc/self/exe")
	if err != nil {
		return errors.New("cannot read the launcher executable")
	}
	defer binary.Close()
	fd, err := unix.Open("/out", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return errors.New("cannot open the launcher volume")
	}
	directory := os.NewFile(uintptr(fd), "/out")
	defer directory.Close()
	return installLauncher(directory, binary)
}

func installLauncher(directory, binary *os.File) error {
	info, err := binary.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return errors.New("invalid launcher executable")
	}
	destination := int(directory.Fd())
	installed, err := checkInstalledLauncher(destination, binary, info.Size())
	if err != nil {
		return err
	}
	if installed {
		return directory.Sync()
	}
	temporary := ".iori-launch-" + rand.Text()
	fd, err := unix.Openat(destination, temporary, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return errors.New("cannot create the launcher on the volume")
	}
	file := os.NewFile(uintptr(fd), temporary)
	defer file.Close()
	defer unix.Unlinkat(destination, temporary, 0)

	written, err := io.Copy(file, io.NewSectionReader(binary, 0, info.Size()))
	if err != nil || written != info.Size() {
		return errors.New("cannot copy the launcher executable")
	}
	if err := file.Chmod(0555); err != nil {
		return errors.New("cannot set launcher executable permissions")
	}
	if err := file.Sync(); err != nil {
		return errors.New("cannot sync the launcher executable")
	}
	// Publish a complete executable without overwriting an existing entry.
	// An exact repeat is safe after an init restart.
	if err := unix.Renameat2(destination, temporary, destination, installName, unix.RENAME_NOREPLACE); err != nil {
		if !errors.Is(err, unix.EEXIST) {
			return errors.New("cannot publish the launcher executable")
		}
		installed, err := checkInstalledLauncher(destination, binary, info.Size())
		if err != nil || !installed {
			return errors.New("conflicting launcher executable")
		}
	}
	if err := directory.Sync(); err != nil {
		return errors.New("cannot sync the launcher volume")
	}
	return nil
}

func checkInstalledLauncher(directory int, binary *os.File, size int64) (bool, error) {
	fd, err := unix.Openat(directory, installName, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	if err != nil {
		return false, errors.New("cannot inspect the installed launcher")
	}
	file := os.NewFile(uintptr(fd), installName)
	defer file.Close()
	info, err := file.Stat()
	if err != nil || info.Mode() != 0555 || info.Size() != size {
		return false, errors.New("conflicting launcher executable")
	}
	expected := sha256.New()
	sourceBytes, err := io.Copy(expected, io.NewSectionReader(binary, 0, size))
	if err != nil || sourceBytes != size {
		return false, errors.New("cannot hash the launcher executable")
	}
	actual := sha256.New()
	read, err := io.Copy(actual, io.LimitReader(file, size+1))
	if err != nil || read != size || !bytes.Equal(actual.Sum(nil), expected.Sum(nil)) {
		return false, errors.New("conflicting launcher executable")
	}
	return true, nil
}

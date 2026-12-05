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

	"golang.org/x/sys/unix"
)

const installName = "iori-launch"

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
	temporary := ".iori-launch-" + rand.Text()
	fd, err := unix.Openat(destination, temporary, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return errors.New("cannot create the launcher on the volume")
	}
	file := os.NewFile(uintptr(fd), temporary)
	defer file.Close()
	defer unix.Unlinkat(destination, temporary, 0)

	hash := sha256.New()
	written, err := io.Copy(io.MultiWriter(file, hash), io.NewSectionReader(binary, 0, info.Size()))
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
	if err := unix.Linkat(destination, temporary, destination, installName, 0); err != nil {
		if !errors.Is(err, unix.EEXIST) || !sameInstalledLauncher(destination, written, hash.Sum(nil)) {
			return errors.New("cannot publish the launcher executable")
		}
	}
	if err := directory.Sync(); err != nil {
		return errors.New("cannot sync the launcher volume")
	}
	return nil
}

func sameInstalledLauncher(directory int, size int64, digest []byte) bool {
	fd, err := unix.Openat(directory, installName, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	file := os.NewFile(uintptr(fd), installName)
	defer file.Close()
	info, err := file.Stat()
	if err != nil || info.Mode() != 0555 || info.Size() != size {
		return false
	}
	hash := sha256.New()
	read, err := io.Copy(hash, io.LimitReader(file, size+1))
	return err == nil && read == size && bytes.Equal(hash.Sum(nil), digest)
}

//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

func loadInstalledPublicPinValues() (map[string]string, error) {
	mount, err := openProjectedMount(installedPublicPinsMount)
	if err != nil {
		return nil, errInstalledPublicPins
	}
	defer mount.close()
	if !mount.readOnly() {
		return nil, errInstalledPublicPins
	}
	return readPublicPinGeneration(mount)
}

// A generation can disappear during kubelet rotation. Retrying always reads
// all eight files from a new generation descriptor.
func readPublicPinGeneration(mount *projectedMount) (map[string]string, error) {
	var snapshot map[string]string
	err := mount.withGeneration(installedPublicPinNames[:], 3, func(directory int) error {
		fd, err := unix.Openat(directory, ".", projectedDirFlags, 0)
		if err != nil {
			return err
		}
		generation := os.NewFile(uintptr(fd), "iori-public-pins-generation")
		entries, err := generation.ReadDir(len(installedPublicPinNames) + 1)
		_ = generation.Close()
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if len(entries) < len(installedPublicPinNames) {
			return unix.ENOENT
		}
		if len(entries) != len(installedPublicPinNames) {
			return errInstalledPublicPins
		}
		values := make(map[string]string, len(installedPublicPinNames))
		for _, name := range installedPublicPinNames {
			raw, err := readProjectedFile(directory, name, 64, false, nil)
			if err != nil {
				return err
			}
			values[name] = string(raw)
		}
		snapshot = values
		return nil
	})
	if err != nil {
		return nil, errInstalledPublicPins
	}
	return snapshot, nil
}

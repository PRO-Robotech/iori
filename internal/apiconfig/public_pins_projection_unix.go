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

func loadInstalledPublicPinValues(names []string) (map[string]string, error) {
	return loadProjectedPublicPinValues(installedPublicPinsMount, names)
}

func loadProjectedPublicPinValues(path string, names []string) (map[string]string, error) {
	mount, err := openProjectedMount(path)
	if err != nil {
		return nil, errInstalledPublicPins
	}
	defer mount.close()
	if !mount.readOnly() {
		return nil, errInstalledPublicPins
	}
	return readPublicPinGeneration(mount, names)
}

// A generation can disappear during kubelet rotation. Retrying always reads
// the installation's complete set of files from a new generation descriptor.
func readPublicPinGeneration(mount *projectedMount, names []string) (map[string]string, error) {
	var snapshot map[string]string
	err := mount.withGeneration(names, 3, func(directory int) error {
		fd, err := unix.Openat(directory, ".", projectedDirFlags, 0)
		if err != nil {
			return err
		}
		generation := os.NewFile(uintptr(fd), "iori-public-pins-generation")
		entries, err := generation.ReadDir(len(names) + 1)
		_ = generation.Close()
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if len(entries) < len(names) {
			return unix.ENOENT
		}
		if len(entries) != len(names) {
			return errInstalledPublicPins
		}
		values := make(map[string]string, len(names))
		for _, name := range names {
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

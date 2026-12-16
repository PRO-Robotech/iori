// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package adapterstage installs the exact candidate binary into a shared
// emptyDir for a stock image that does not contain the Iori adapter.
package adapterstage

import (
	"errors"
	"io"
	"os"
	"path/filepath"
)

func Install(workMount string) error {
	adapterPath := filepath.Join(workMount, "iori-adapter")
	source, err := os.Executable()
	if err != nil {
		return errors.New("could not locate the Iori adapter")
	}
	in, err := os.Open(source)
	if err != nil {
		return errors.New("could not open the Iori adapter")
	}
	defer in.Close()
	temp, err := os.CreateTemp(workMount, ".adapter-")
	if err != nil {
		return errors.New("could not stage the Iori adapter")
	}
	defer os.Remove(temp.Name())
	size, copyErr := io.Copy(temp, io.LimitReader(in, (128<<20)+1))
	permissionErr := temp.Chmod(0550)
	closeErr := temp.Close()
	if copyErr != nil || permissionErr != nil || closeErr != nil || size == 0 || size > 128<<20 ||
		os.Rename(temp.Name(), adapterPath) != nil {
		return errors.New("could not install the Iori adapter")
	}
	return nil
}

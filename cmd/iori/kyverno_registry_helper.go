// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	kyvernoDockerHelper       = "docker-credential-iori-zot"
	kyvernoRegistry           = "zot.prt-zot.svc.cluster.local:5000"
	kyvernoVerifierTokenFile  = "/var/run/secrets/iori-registry/token"
	kyvernoHelperDirectory    = "/run/iori/registry-helper"
	kyvernoVerifierTokenLimit = 16 << 10
)

func runKyvernoDockerHelper(args []string, stdin io.Reader, stdout io.Writer, tokenFile string) int {
	if len(args) != 1 || args[0] != "get" {
		fmt.Fprintln(stdout, "unsupported credential helper operation")
		return 1
	}
	server, err := io.ReadAll(io.LimitReader(stdin, 256))
	if err != nil || len(server) == 256 || strings.TrimSpace(string(server)) != kyvernoRegistry {
		// Docker's native store treats this response as a credential miss.
		fmt.Fprintln(stdout, "credentials not found in native keychain")
		return 1
	}
	file, err := os.Open(tokenFile)
	if err != nil {
		fmt.Fprintln(stdout, "cannot read projected registry token")
		return 1
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, kyvernoVerifierTokenLimit+1))
	defer clear(raw)
	if err != nil || len(raw) > kyvernoVerifierTokenLimit || !compactServiceAccountJWT.Match(raw) {
		fmt.Fprintln(stdout, "invalid projected registry token")
		return 1
	}
	if err := json.NewEncoder(stdout).Encode(struct {
		Username string
		Secret   string
	}{Username: "zot", Secret: string(raw)}); err != nil {
		return 1
	}
	return 0
}

func runInstallKyvernoRegistryHelper(args []string, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "unexpected argument for install-kyverno-registry-helper")
		return 2
	}
	self, err := os.Executable()
	if err != nil || installKyvernoRegistryHelper(self, kyvernoHelperDirectory) != nil {
		fmt.Fprintln(stderr, "cannot install Kyverno registry helper")
		return 1
	}
	return 0
}

func installKyvernoRegistryHelper(executable, directory string) error {
	source, err := os.Open(executable)
	if err != nil {
		return err
	}
	defer source.Close()
	staged, err := os.CreateTemp(directory, ".iori-registry-helper-*")
	if err != nil {
		return err
	}
	defer os.Remove(staged.Name())
	defer staged.Close()
	if _, err := io.Copy(staged, source); err != nil {
		return err
	}
	if err := staged.Chmod(0555); err != nil {
		return err
	}
	if err := staged.Close(); err != nil {
		return err
	}
	return os.Rename(staged.Name(), filepath.Join(directory, kyvernoDockerHelper))
}

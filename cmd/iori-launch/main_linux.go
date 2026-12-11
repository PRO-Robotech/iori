// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	vaultVolume = "/vault/secrets"
	maxBindings = 32 // EnvBinding limit in internal/spec/bindings.go.
)

// EnvBinding names in internal/spec/bindings.go have the same syntax.
var bindingName = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)

type binding struct {
	name      string
	file      string // Relative to the protected Vault volume.
	kvVersion int64
}

func main() {
	var err error
	switch {
	case len(os.Args) > 1 && os.Args[1] == "--prepare-values":
		err = prepareValueFiles(os.Args[2:])
	case len(os.Args) == 2 && os.Args[1] == "--install":
		err = installSelf()
	default:
		err = launch(os.Args[1:], os.Environ(), openValueVolume)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "iori-launch:", err)
		os.Exit(1)
	}
}

func launch(args, baseEnv []string, openVolume func() (*os.File, error)) error {
	bindings, argv, err := parseArgs(args)
	if err != nil {
		return err
	}
	env := baseEnv
	if len(bindings) > 0 {
		env, err = loadValues(bindings, baseEnv, openVolume)
		if err != nil {
			return err
		}
	}
	return execute(argv, env)
}

func parseArgs(args []string) ([]binding, []string, error) {
	var bindings []binding
	seen := make(map[string]struct{})
	for len(args) > 0 {
		if args[0] == "--" && len(args) > 1 && args[1] != "" {
			return bindings, args[1:], nil
		}
		if args[0] != "--value-file" || len(args) < 2 || len(bindings) == maxBindings {
			break
		}
		name, source, _ := strings.Cut(args[1], "=")
		version, absolute, versioned := strings.Cut(source, ":")
		kvVersion, err := strconv.ParseInt(version, 10, 64)
		file, inVolume := strings.CutPrefix(absolute, vaultVolume+"/")
		if !bindingName.MatchString(name) || !versioned || err != nil || kvVersion <= 0 || strconv.FormatInt(kvVersion, 10) != version ||
			!inVolume || file == "." || !fs.ValidPath(file) || strings.ContainsRune(file, 0) {
			return nil, nil, errors.New("invalid value-file binding")
		}
		if _, duplicate := seen[name]; duplicate {
			return nil, nil, errors.New("duplicate value-file binding")
		}
		seen[name] = struct{}{}
		bindings = append(bindings, binding{name: name, file: file, kvVersion: kvVersion})
		args = args[2:]
	}
	return nil, nil, errors.New("invalid launch arguments")
}

func execute(argv, env []string) error {
	if strings.ContainsRune(argv[0], '/') {
		return execError(unix.Exec(argv[0], argv, env))
	}
	for _, entry := range env {
		path, isPath := strings.CutPrefix(entry, "PATH=")
		if isPath {
			return executeFromPath(path, argv, env)
		}
	}
	return errors.New("executable was not found in PATH")
}

func executeFromPath(path string, argv, env []string) error {
	var permissionDenied bool
	for _, directory := range strings.Split(path, ":") {
		if directory == "" {
			directory = "."
		}
		// Preserve directory components such as symlink/.. for the kernel.
		err := unix.Exec(directory+"/"+argv[0], argv, env)
		switch err {
		case unix.ENOENT, unix.ENOTDIR:
			continue
		case unix.EACCES:
			permissionDenied = true
		default:
			return execError(err)
		}
	}
	if permissionDenied {
		return execError(unix.EACCES)
	}
	return errors.New("executable was not found in PATH")
}

func execError(err error) error {
	switch err {
	case unix.ENOENT, unix.ENOTDIR:
		return errors.New("executable or its interpreter is unavailable")
	case unix.EACCES:
		return errors.New("permission to execute application denied")
	case unix.ENOEXEC:
		return errors.New("unsupported executable format")
	case unix.E2BIG:
		return errors.New("launch arguments or environment exceed system limits")
	default:
		return errors.New("cannot execute application")
	}
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformsecrets

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	kanameProgram       = "/usr/local/bin/kaname"
	kanameKeysDirectory = "/var/run/kaname/bao-keys"
	jwksEnv             = "KANAME_JWKS_ENC_KEY="
	secondFactorEnv     = "KANAME_SECOND_FACTOR_ENC_KEY="
)

// ServeKaname bridges the pinned Kaname binary's environment contract and
// the two files rendered by its Agent. The executable, arguments, inputs and
// variable names are fixed. Only the replacement process receives the keys.
func ServeKaname() error {
	env, err := kanameEnvironment(kanameKeysDirectory, os.Environ())
	if err != nil {
		return err
	}
	if err := unix.Exec(kanameProgram, []string{kanameProgram, "serve"}, env); err != nil {
		return errors.New("cannot start the pinned Kaname service")
	}
	return nil
}

func kanameEnvironment(dir string, inherited []string) ([]string, error) {
	for _, entry := range inherited {
		if strings.HasPrefix(entry, jwksEnv) || strings.HasPrefix(entry, secondFactorEnv) {
			return nil, errors.New("unexpected inherited Kaname wrapping key")
		}
	}
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, errors.New("missing Kaname Agent volume")
	}
	defer unix.Close(fd)
	jwks, err := kanameKey(fd, "jwks-encryption.key", KanameJWKSEncryption)
	if err != nil {
		return nil, err
	}
	defer clear(jwks)
	mfa, err := kanameKey(fd, "second-factor-encryption.key", KanameSecondFactorEncryption)
	if err != nil {
		return nil, err
	}
	defer clear(mfa)
	if bytes.Equal(jwks, mfa) {
		return nil, errors.New("Kaname wrapping keys must be distinct")
	}
	return append(inherited, jwksEnv+string(jwks), secondFactorEnv+string(mfa)), nil
}

func kanameKey(dir int, name string, key Key) ([]byte, error) {
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, errors.New("missing Kaname Agent key")
	}
	file := os.NewFile(uintptr(fd), name)
	defer file.Close()
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Nlink != 1 ||
		stat.Uid != uint32(os.Geteuid()) || (stat.Mode&07777 != 0400 && stat.Mode&07777 != 0600) {
		return nil, errors.New("unexpected Kaname Agent file permissions")
	}
	value, err := io.ReadAll(io.LimitReader(file, 2*keySize+1))
	if err != nil || !validValue(key, value) {
		clear(value)
		return nil, errors.New("invalid Kaname Agent key encoding")
	}
	return value, nil
}

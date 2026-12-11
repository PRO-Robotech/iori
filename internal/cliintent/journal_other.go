//go:build !darwin && !dragonfly && !freebsd && !linux && !netbsd && !openbsd

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliintent

import "context"

type journalFile struct{ key string }

func lockJournal(context.Context, string, string) (*journalFile, string, error) {
	return nil, "", ErrUnsupported
}

func (*journalFile) read() ([]byte, error) { return nil, ErrUnsupported }

func (*journalFile) put(context.Context, []byte, []byte) error { return ErrUnsupported }

func (*journalFile) close() error { return ErrUnsupported }

func loadVaultKey(context.Context, bool) ([vaultKeySize]byte, error) {
	return [vaultKeySize]byte{}, ErrUnsupported
}

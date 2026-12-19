// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioricred

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

// MaxProfileBytes задаёт общий предел чтения и сохранения профиля.
const MaxProfileBytes = 64 << 10

// ErrTokenFile означает недоступный или незащищённый источник удостоверения.
var ErrTokenFile = errors.New("cannot read the protected Iori token file")

// ReadProfile reads a bounded operator configuration from a trusted path.
func ReadProfile(path string) ([]byte, error) {
	raw, err := trustedfile.Read(path, MaxProfileBytes, false)
	if err != nil {
		return nil, errors.New("cannot read the trusted Iori profile")
	}
	return raw, nil
}

// FileProvider перечитывает выбранный файл при каждой попытке. Допустим один завершающий перевод строки.
func (v *Verifier) FileProvider(path string) ioriclient.CredentialProvider {
	read := v.VerifiedFileProvider(path)
	return func(ctx context.Context) (ioriclient.Credential, error) {
		verified, err := read(ctx)
		return verified.Credential, err
	}
}

// VerifiedFileProvider reads a protected token and returns the verified
// credential and its session metadata from the same verification.
func (v *Verifier) VerifiedFileProvider(path string) func(context.Context) (Verified, error) {
	var pathErr error
	if path != "" && !filepath.IsAbs(path) {
		var directory string
		directory, pathErr = os.Getwd()
		path = directory + string(filepath.Separator) + path
	}
	return func(ctx context.Context) (Verified, error) {
		if err := ctx.Err(); err != nil {
			return Verified{}, err
		}
		if path == "" || pathErr != nil {
			return Verified{}, ErrTokenFile
		}
		raw, err := trustedfile.Read(path, maxTokenBytes+2, true)
		if err != nil {
			return Verified{}, ErrTokenFile
		}
		defer clear(raw)
		if err := ctx.Err(); err != nil {
			return Verified{}, err
		}
		token, trailingNewline := strings.CutSuffix(string(raw), "\n")
		if trailingNewline {
			token = strings.TrimSuffix(token, "\r")
		}
		return v.Verify(token)
	}
}

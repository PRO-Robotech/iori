// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"

	"github.com/PRO-Robotech/iori/internal/kindidentity"
)

func publishKindIdentity(ctx context.Context, path string) error {
	var cfg kindidentity.Config
	if err := readKindConfig(path, &cfg); err != nil {
		return err
	}
	return kindidentity.Publish(ctx, cfg)
}

func projectKindKeys(ctx context.Context, path string) error {
	var cfg kindidentity.ProjectionConfig
	if err := readKindConfig(path, &cfg); err != nil {
		return err
	}
	return kindidentity.ProjectKeys(ctx, cfg)
}

func readKindConfig(path string, dest any) error {
	file, err := os.Open(path)
	if err != nil {
		return errors.New("could not read the Kind identity configuration")
	}
	defer file.Close()
	const maxConfig = 4096
	raw, err := io.ReadAll(io.LimitReader(file, maxConfig+1))
	if err != nil || len(raw) > maxConfig {
		return errors.New("invalid Kind identity configuration size")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dest); err != nil || decoder.Decode(new(any)) != io.EOF {
		return errors.New("invalid Kind identity configuration")
	}
	return nil
}

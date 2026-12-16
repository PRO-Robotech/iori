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

	"github.com/PRO-Robotech/iori/internal/kindpublisher"
)

func runKindPublisher(ctx context.Context, path string) error {
	file, err := os.Open(path)
	if err != nil {
		return errors.New("could not read the launch publisher configuration")
	}
	defer file.Close()
	const limit = 4096
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(raw) > limit {
		return errors.New("invalid launch publisher configuration size")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var cfg kindpublisher.Config
	if err := decoder.Decode(&cfg); err != nil || decoder.Decode(new(any)) != io.EOF {
		return errors.New("invalid launch publisher configuration")
	}
	return kindpublisher.Run(ctx, cfg)
}

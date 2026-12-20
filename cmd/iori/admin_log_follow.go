// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"context"
	"fmt"
	"io"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

type adminLogFollowKey struct{}

type adminLogFollowInput struct {
	input   *bufio.Reader
	request func(string) error
	invalid bool
}

func (c *adminLogFollowInput) follow(ctx context.Context, query ioriclient.LogQuery, read logPageReader, stdout, stderr io.Writer) int {
	if err := c.request(adminConsolePrivateFrame); err != nil {
		return 3
	}
	fmt.Fprintln(stderr, "Press Enter to stop viewing logs and return to the console.")
	follow, cancel := context.WithCancel(ctx)
	defer cancel()
	input := make(chan error, 1)
	go func() {
		line, err := c.input.ReadSlice('\n')
		clear(line)
		input <- err
		cancel()
	}()
	code := followLogPages(follow, query, read, stdout, stderr, "")

	// Consume the complete private input frame before reading another command,
	// even when the most recent log request has already failed.
	var err error
	select {
	case err = <-input:
	default:
		if ctx.Err() == nil {
			fmt.Fprintln(stderr, "Press Enter to return to the console.")
		}
		err = <-input
	}
	if ctx.Err() != nil {
		return ioriclient.ExitCode(ctx.Err())
	}
	if err != nil && err != io.EOF {
		c.invalid = true
		return 3
	}
	if code == 130 {
		return 0
	}
	return code
}

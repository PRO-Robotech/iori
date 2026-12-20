// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

func TestAdminLogFollowReturnsToConsoleWithoutLosingNextCommand(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	r, w := io.Pipe()
	defer r.Close()
	defer w.Close()
	reader := bufio.NewReader(r)
	requested := make(chan string, 1)
	console := adminLogFollowInput{input: reader, request: func(frame string) error {
		requested <- frame
		return nil
	}}
	onRequest := make(chan context.Context, 1)
	read := func(ctx context.Context, _ ioriclient.LogQuery) (any, ioriclient.ResponseMeta, error) {
		onRequest <- ctx
		<-ctx.Done()
		return nil, ioriclient.ResponseMeta{}, ctx.Err()
	}
	var diagnostics bytes.Buffer
	finished := make(chan int, 1)
	go func() {
		finished <- console.follow(ctx, ioriclient.LogQuery{Start: 100, End: 110, Limit: 1}, read, io.Discard, &diagnostics)
	}()
	var requestCtx context.Context
	select {
	case requestCtx = <-onRequest:
	case <-ctx.Done():
		t.Fatal("the follow request did not start")
	}
	if mode := <-requested; mode != adminConsolePrivateFrame {
		t.Fatalf("unexpected terminal input request %q", mode)
	}
	if _, err := io.WriteString(w, "\nget accounts\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-finished:
		if code != 0 || console.invalid || requestCtx.Err() != context.Canceled || ctx.Err() != nil {
			t.Fatalf("stopped follow with code %d, request %v, session %v", code, requestCtx.Err(), ctx.Err())
		}
	case <-ctx.Done():
		t.Fatal("stopping the follow request did not return to the console")
	}
	if next, err := reader.ReadString('\n'); err != nil || next != "get accounts\n" {
		t.Fatalf("the next console command was not preserved: %q, %v", next, err)
	}
	if !strings.Contains(diagnostics.String(), "Press Enter to stop viewing logs") {
		t.Fatal("the terminal did not explain how to return to the console")
	}
}

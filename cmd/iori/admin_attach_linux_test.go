// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

func TestAdminTunnelAttachHidesOnLocalTerminalAndRestoresEcho(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		conn, err := listener.Accept()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		reader := bufio.NewReader(conn)
		command, err := reader.ReadString('\n')
		if err != nil || command != "register --email "+registerTestEmail+"\n" {
			t.Error("the registration handshake is invalid")
			return
		}
		for _, step := range []struct{ prompt, line string }{
			{"Kaname password needed", registerTestPassword},
			{"Kaname email code needed", registerTestCode},
		} {
			_, _ = io.WriteString(conn, step.prompt+"\n")
			line, err := reader.ReadString('\n')
			if err != nil || line != step.line+"\n" {
				t.Error("the protected terminal input did not reach the tunnel")
				return
			}
		}
		_, _ = io.WriteString(conn, "Registration complete\n")
		writeAdminTunnelExit(conn, 0)
	}()
	master, terminal := openAdminRegistrationTestPTY(t)
	original := adminRegistrationTestTermios(t, terminal)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	finished := make(chan int, 1)
	port := strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
	go func() {
		finished <- runAdminAttach(ctx, []string{"--port", port, "register", "--email", registerTestEmail}, terminal, terminal, terminal)
	}()
	var transcript bytes.Buffer
	for _, step := range []struct{ prompt, line string }{
		{"Kaname password needed", registerTestPassword},
		{"Kaname email code needed", registerTestCode},
	} {
		readAdminRegistrationTestPTY(t, master, &transcript, step.prompt)
		assertAdminRegistrationTestEchoDisabled(t, terminal)
		if _, err := io.WriteString(master, step.line+"\r"); err != nil {
			t.Fatal("could not supply terminal input")
		}
	}
	readAdminRegistrationTestPTY(t, master, &transcript, "Registration complete")
	select {
	case exit := <-finished:
		if exit != 0 {
			t.Fatalf("attach exited %d", exit)
		}
	case <-ctx.Done():
		t.Fatal("attach did not finish")
	}
	<-serverDone
	if after := adminRegistrationTestTermios(t, terminal); after != original {
		t.Fatal("attach did not restore the original terminal settings")
	}
	assertAdminRegistrationSecretsRedacted(t, &transcript, &bytes.Buffer{})
}

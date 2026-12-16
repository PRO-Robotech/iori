// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestAdminRegisterTerminalHidesInputAndRestoresSettings(t *testing.T) {
	var calls atomic.Int32
	server := newAdminRegistrationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]string{"csrfToken": registerTestCSRF})
			return
		}
		var fields map[string]string
		if err := json.NewDecoder(r.Body).Decode(&fields); err != nil {
			t.Error("the terminal did not supply a valid form")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case "/iam/v1/auth/register":
			if fields["password"] != registerTestPassword {
				t.Error("the protected terminal did not preserve the password")
			}
			_, _ = io.WriteString(w, `{"session":{"emailVerified":false}}`)
		case "/iam/v1/auth/verify-email/confirm":
			if fields["code"] != registerTestCode {
				t.Error("the protected terminal did not preserve the code")
			}
			_, _ = io.WriteString(w, `{"session":{"emailVerified":true}}`)
		default:
			t.Error("the terminal submitted an unexpected form")
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	setAdminRegistrationTestConfig(t, server.URL, server.Certificate().Raw)
	for _, test := range []struct {
		name, input, diagnostic string
		exit                    int
		requests                int32
	}{
		{"success", registerTestPassword + "\r", "Email verified", 0, 4},
		{"empty input", "\r", "Cannot read the Kaname password", 3, 0},
		{"canceled input", "", "Kaname registration canceled", 130, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			calls.Store(0)
			master, terminal := openAdminRegistrationTestPTY(t)
			original := adminRegistrationTestTermios(t, terminal)
			var transcript bytes.Buffer
			ctx, cancel := context.WithCancel(t.Context())
			result, finished := make(chan int, 1), make(chan struct{})
			go func() {
				defer close(finished)
				result <- runAdminRegister(ctx, []string{"--email", registerTestEmail}, terminal, terminal, terminal)
			}()
			t.Cleanup(func() {
				cancel()
				select {
				case <-finished:
				case <-time.After(5 * time.Second):
					t.Error("terminal registration did not stop on cancellation")
				}
			})
			readAdminRegistrationTestPTY(t, master, &transcript, "password required")
			assertAdminRegistrationTestEchoDisabled(t, terminal)
			if test.input == "" {
				cancel()
			} else if _, err := io.WriteString(master, test.input); err != nil {
				t.Fatal("could not write test password input")
			}
			if test.exit == 0 {
				readAdminRegistrationTestPTY(t, master, &transcript, "code from the Kaname email")
				assertAdminRegistrationTestEchoDisabled(t, terminal)
				if _, err := io.WriteString(master, registerTestCode+"\r"); err != nil {
					t.Fatal("could not write test verification code")
				}
			}
			readAdminRegistrationTestPTY(t, master, &transcript, test.diagnostic)
			select {
			case got := <-result:
				if got != test.exit || calls.Load() != test.requests {
					t.Fatalf("registration got exit %d with %d requests, want exit %d and %d requests", got, calls.Load(), test.exit, test.requests)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("terminal registration did not finish")
			}
			if after := adminRegistrationTestTermios(t, terminal); after != original {
				t.Error("the original terminal settings were not restored")
			}
			assertAdminRegistrationSecretsRedacted(t, &transcript, &bytes.Buffer{})
		})
	}
}

func openAdminRegistrationTestPTY(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	masterFD, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOCTTY|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	master := os.NewFile(uintptr(masterFD), "admin-registration-pty")
	t.Cleanup(func() { _ = master.Close() })
	if err := unix.IoctlSetPointerInt(masterFD, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	number, err := unix.IoctlGetInt(masterFD, unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	terminal, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", number), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = terminal.Close() })
	original := adminRegistrationTestTermios(t, terminal)
	original.Lflag |= unix.ICANON | unix.ECHO | unix.ECHONL
	if err := unix.IoctlSetTermios(int(terminal.Fd()), unix.TCSETS, &original); err != nil {
		t.Fatal(err)
	}
	return master, terminal
}

func readAdminRegistrationTestPTY(t *testing.T, master *os.File, transcript *bytes.Buffer, expected string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var data [1024]byte
	fds := []unix.PollFd{{Fd: int32(master.Fd()), Events: unix.POLLIN}}
	for time.Now().Before(deadline) {
		if bytes.Contains(transcript.Bytes(), []byte(expected)) {
			return
		}
		ready, err := unix.Poll(fds, 100)
		if errors.Is(err, unix.EINTR) || err == nil && ready == 0 {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		n, err := unix.Read(int(fds[0].Fd), data[:])
		if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
			continue
		}
		if err != nil || n == 0 {
			t.Fatalf("terminal read stopped with %d bytes, error %v", n, err)
		}
		_, _ = transcript.Write(data[:n])
	}
	t.Fatalf("did not see terminal output containing %q", expected)
}

func assertAdminRegistrationTestEchoDisabled(t *testing.T, terminal *os.File) {
	t.Helper()
	if current := adminRegistrationTestTermios(t, terminal); current.Lflag&(unix.ECHO|unix.ECHONL) != 0 {
		t.Fatal("terminal echo was enabled during credential input")
	}
}

func adminRegistrationTestTermios(t *testing.T, terminal *os.File) unix.Termios {
	t.Helper()
	state, err := unix.IoctlGetTermios(int(terminal.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	return *state
}

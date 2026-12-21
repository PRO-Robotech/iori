// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controlpull

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func testPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "iori-pull-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "api", "controller.sock")
}

func testQueue(t *testing.T, path string) *Queue {
	t.Helper()
	q, err := Listen(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := q.Close(); err != nil {
			t.Error(err)
		}
	})
	return q
}

func testWorker(t *testing.T, path string, concurrency int, handle Handler) context.CancelFunc {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, path, concurrency, handle) }()
	t.Cleanup(func() {
		cancel()
		if err := waitValue(t, done); !errors.Is(err, context.Canceled) {
			t.Errorf("Run returned %v", err)
		}
	})
	return cancel
}

func waitValue[T any](t *testing.T, values <-chan T) T {
	t.Helper()
	select {
	case value := <-values:
		return value
	case <-time.After(4 * time.Second):
		t.Fatal("timed out waiting for worker")
		var zero T
		return zero
	}
}

func TestRoundTripAndBounds(t *testing.T) {
	path := testPath(t)
	q := testQueue(t, path)
	for name, want := range map[string]os.FileMode{path: os.ModeSocket | 0600, filepath.Dir(path): os.ModeDir | 0700} {
		if info, err := os.Stat(name); err != nil || info.Mode() != want {
			t.Fatalf("unexpected local ACL on %s: %v, %v", name, info, err)
		}
	}
	request := bytes.Repeat([]byte{0x11}, maxRequestSize)
	response := bytes.Repeat([]byte{0xfe}, maxResponseSize)
	testWorker(t, path, 1, func(ctx context.Context, payload []byte, confirm Confirm) ([]byte, error) {
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > 10*time.Second || confirm != nil || !bytes.Equal(request, payload) {
			return nil, errors.New("unexpected job")
		}
		return response, nil
	})
	if got, err := q.Exchange(t.Context(), request, nil); err != nil || !bytes.Equal(got, response) {
		t.Fatalf("round trip returned %d bytes, %v", len(got), err)
	}
	if _, err := q.Exchange(t.Context(), append(request, 0), nil); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("oversize request returned %v", err)
	}
}

func TestConfirmation(t *testing.T) {
	path := testPath(t)
	q := testQueue(t, path)
	issued := time.Unix(1000, 123).UTC()
	expires := time.Unix(1100, 456).UTC()
	digest := [32]byte{1, 2, 3, 4}
	var calls atomic.Int32
	retention := make(chan Confirm, 1)
	testWorker(t, path, 1, func(ctx context.Context, payload []byte, confirm Confirm) ([]byte, error) {
		if confirm == nil {
			return nil, errors.New("missing confirmation callback")
		}
		retention <- confirm
		value, start, end, err := confirm(ctx, string(payload), digest)
		if err != nil || !issued.Equal(start) || !expires.Equal(end) {
			return nil, errors.New("confirmation did not round trip")
		}
		if _, _, _, err := confirm(ctx, string(payload), digest); !errors.Is(err, ErrUnavailable) {
			return nil, errors.New("confirmation accepted a repeat")
		}
		return []byte(value), nil
	})
	got, err := q.Exchange(t.Context(), []byte("challenge"), func(_ context.Context, value string, gotDigest [32]byte) (string, time.Time, time.Time, error) {
		calls.Add(1)
		if value != "challenge" || gotDigest != digest {
			return "", time.Time{}, time.Time{}, errors.New("unexpected confirmation request")
		}
		return "confirmed", issued, expires, nil
	})
	if err != nil || string(got) != "confirmed" {
		t.Fatalf("confirmation result = %q, %v", got, err)
	}
	retained := waitValue(t, retention)
	if _, _, _, err := retained(t.Context(), "replay", digest); !errors.Is(err, ErrUnavailable) || calls.Load() != 1 {
		t.Fatalf("confirmation escaped the exchange: %v, %d calls", err, calls.Load())
	}
}

func TestErrorsStayLocal(t *testing.T) {
	path := testPath(t)
	q := testQueue(t, path)
	confirmationErrors := make(chan error, 1)
	testWorker(t, path, 1, func(ctx context.Context, payload []byte, confirm Confirm) ([]byte, error) {
		switch string(payload) {
		case "oversize":
			return make([]byte, maxResponseSize+1), nil
		case "skip confirmation":
			return []byte("unconfirmed"), nil
		}
		if confirm == nil {
			return nil, errors.New("private worker failure")
		}
		_, _, _, err := confirm(ctx, "challenge", [32]byte{})
		confirmationErrors <- err
		return []byte("unconfirmed"), nil
	})
	for _, request := range []string{"handler error", "oversize"} {
		if _, err := q.Exchange(t.Context(), []byte(request), nil); err != ErrRemote {
			t.Fatalf("%s leaked error to API: %v", request, err)
		}
	}
	reject := func(context.Context, string, [32]byte) (string, time.Time, time.Time, error) {
		return "", time.Time{}, time.Time{}, errors.New("private API failure")
	}
	for _, request := range []string{"skip confirmation", "failed confirmation"} {
		if response, err := q.Exchange(t.Context(), []byte(request), reject); response != nil || err != ErrRemote {
			t.Fatalf("%s returned %q, %v", request, response, err)
		}
	}
	if err := waitValue(t, confirmationErrors); err != ErrRemote {
		t.Fatalf("confirmation returned %v to the worker", err)
	}
}

func TestQueueRejectsUnconfirmedResult(t *testing.T) {
	for _, attempt := range []bool{false, true} {
		name := "missing confirmation"
		if attempt {
			name = "failed confirmation"
		}
		t.Run(name, func(t *testing.T) {
			path := testPath(t)
			q := testQueue(t, path)
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			peer, err := dial(ctx, path)
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			deadline, _ := ctx.Deadline()
			if err := peer.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			completed := make(chan outcome, 1)
			var calls atomic.Int32
			go func() {
				response, err := q.Exchange(ctx, nil, func(context.Context, string, [32]byte) (string, time.Time, time.Time, error) {
					calls.Add(1)
					return "", time.Time{}, time.Time{}, errors.New("private API failure")
				})
				completed <- outcome{response: response, err: err}
			}()
			if message, err := readFrame(peer, true); err != nil || message.kind != jobWithConfirm {
				t.Fatalf("expected jobWithConfirm, received frame %v, %v", message.kind, err)
			}
			var wantCalls int32
			if attempt {
				wantCalls = 1
				if err := writeFrame(peer, confirmRequest, make([]byte, digestSize)); err != nil {
					t.Fatal(err)
				}
				if message, err := readFrame(peer, true); err != nil || message.kind != confirmFailed {
					t.Fatalf("expected confirmFailed, received frame %v, %v", message.kind, err)
				}
			}
			if err := writeFrame(peer, result, []byte("unconfirmed")); err != nil {
				t.Fatal(err)
			}
			if got := waitValue(t, completed); got.response != nil || got.err != ErrUnavailable || calls.Load() != wantCalls {
				t.Fatalf("Exchange returned %q, %v after %d confirmation calls", got.response, got.err, calls.Load())
			}
		})
	}
}

func TestCancellationPreventsConfirmation(t *testing.T) {
	path := testPath(t)
	q := testQueue(t, path)
	started := make(chan struct{})
	workerResult := make(chan error, 1)
	testWorker(t, path, 1, func(ctx context.Context, _ []byte, confirm Confirm) ([]byte, error) {
		close(started)
		<-ctx.Done()
		_, _, _, err := confirm(context.Background(), "too late", [32]byte{})
		workerResult <- err
		return nil, nil
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var calls atomic.Int32
	apiResult := make(chan error, 1)
	go func() {
		_, err := q.Exchange(ctx, nil, func(context.Context, string, [32]byte) (string, time.Time, time.Time, error) {
			calls.Add(1)
			return "", time.Time{}, time.Time{}, nil
		})
		apiResult <- err
	}()
	waitValue(t, started)
	cancel()
	if err := waitValue(t, apiResult); !errors.Is(err, context.Canceled) {
		t.Fatalf("Exchange returned %v", err)
	}
	if err := waitValue(t, workerResult); err == nil || calls.Load() != 0 {
		t.Fatalf("confirmation accepted after cancellation: %v, %d calls", err, calls.Load())
	}
}

func TestDisconnectCancelsInFlightConfirmation(t *testing.T) {
	path := testPath(t)
	q := testQueue(t, path)
	stopWorker := testWorker(t, path, 1, func(ctx context.Context, _ []byte, confirm Confirm) ([]byte, error) {
		_, _, _, err := confirm(ctx, "challenge", [32]byte{})
		return nil, err
	})
	started := make(chan struct{})
	confirmation := make(chan error, 1)
	apiResult := make(chan error, 1)
	go func() {
		_, err := q.Exchange(t.Context(), nil, func(ctx context.Context, _ string, _ [32]byte) (string, time.Time, time.Time, error) {
			close(started)
			<-ctx.Done()
			confirmation <- ctx.Err()
			return "", time.Time{}, time.Time{}, ctx.Err()
		})
		apiResult <- err
	}()
	waitValue(t, started)
	stopWorker()
	if err := waitValue(t, confirmation); !errors.Is(err, context.Canceled) {
		t.Fatalf("confirmation returned %v", err)
	}
	if err := waitValue(t, apiResult); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Exchange returned %v", err)
	}
}

func TestTimeoutWithoutWorker(t *testing.T) {
	q := testQueue(t, testPath(t))
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
	defer cancel()
	if _, err := q.Exchange(ctx, nil, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Exchange returned %v", err)
	}
}

func TestForeignPathIsPreserved(t *testing.T) {
	for _, name := range []string{"regular", "symlink"} {
		t.Run(name, func(t *testing.T) {
			path := testPath(t)
			if err := os.Mkdir(filepath.Dir(path), 0700); err != nil {
				t.Fatal(err)
			}
			target := path
			if name == "symlink" {
				target += "-target"
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(target, []byte("keep"), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := Listen(t.Context(), path); !errors.Is(err, ErrConfiguration) {
				t.Fatalf("Listen returned %v", err)
			}
			if contents, err := os.ReadFile(path); err != nil || string(contents) != "keep" {
				t.Fatalf("foreign path changed: %q, %v", contents, err)
			}
		})
	}
}

func TestConcurrentJobs(t *testing.T) {
	path := testPath(t)
	q := testQueue(t, path)
	blocked := make(chan struct{})
	started := make(chan struct{})
	testWorker(t, path, 2, func(ctx context.Context, request []byte, _ Confirm) ([]byte, error) {
		if string(request) == "blocked" {
			close(started)
			select {
			case <-blocked:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return request, nil
	})
	first := make(chan outcome, 1)
	go func() {
		response, err := q.Exchange(t.Context(), []byte("blocked"), nil)
		first <- outcome{response: response, err: err}
	}()
	waitValue(t, started)
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	if response, err := q.Exchange(ctx, []byte("second"), nil); err != nil || string(response) != "second" {
		t.Fatalf("second Exchange returned %q, %v", response, err)
	}
	close(blocked)
	if result := waitValue(t, first); result.err != nil || string(result.response) != "blocked" {
		t.Fatalf("first Exchange returned %q, %v", result.response, result.err)
	}
}

func TestIdleExpiryIsNormalWorkerCompletion(t *testing.T) {
	path := testPath(t)
	q, err := listen(t.Context(), path, time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	conn, err := dial(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if !runJob(ctx, conn, func(context.Context, []byte, Confirm) ([]byte, error) {
		t.Error("idle worker received a job")
		return nil, nil
	}) {
		t.Fatal("idle expiry was treated as a worker failure")
	}
}

func TestUnexpectedEOFBacksOff(t *testing.T) {
	path := testPath(t)
	if err := os.Mkdir(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := listener.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	testWorker(t, path, 1, func(context.Context, []byte, Confirm) ([]byte, error) {
		t.Error("worker received a job")
		return nil, nil
	})
	first, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	closed := time.Now()
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	second, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if elapsed := time.Since(closed); elapsed < 100*time.Millisecond {
		t.Fatalf("worker reconnected %s after unexpected EOF", elapsed)
	}
}

func TestReconnectAndStaleSocket(t *testing.T) {
	path := testPath(t)
	if err := os.Mkdir(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	old, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	old.SetUnlinkOnClose(false)
	defer old.Close()
	if _, err := Listen(t.Context(), path); !errors.Is(err, ErrConfiguration) {
		t.Fatalf("Listen replaced a live socket: %v", err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	testWorker(t, path, 1, func(_ context.Context, request []byte, _ Confirm) ([]byte, error) {
		return request, nil
	})
	for _, request := range []string{"first", "after restart"} {
		q := testQueue(t, path)
		got, err := q.Exchange(t.Context(), []byte(request), nil)
		if err != nil || string(got) != request {
			t.Fatalf("Exchange returned %q, %v", got, err)
		}
		if err := q.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("socket remained after Close: %v", err)
		}
	}
}

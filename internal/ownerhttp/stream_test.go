// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ownerhttp

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestExchangeLinesLiveRecheck(t *testing.T) {
	for _, mode := range []string{"ok", "revoked", "extra", "redirect", "oversize", "missing delimiter", "duplicate content type", "lost response", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			var calls, acks atomic.Int32
			cfg := testOwnerConfigFor(t, true, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.ProtoMajor != 2 || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.Header.Get("Content-Type") != "application/x-ndjson" || r.Header.Get("Authorization") != "" || r.Method != "POST" || r.URL.String() != testPath {
					t.Error("unexpected stream envelope")
					return
				}
				in := bufio.NewReader(r.Body)
				if s, err := in.ReadString('\n'); err != nil || s != "{}\n" {
					t.Error("missing opening")
					return
				}
				w.Header().Set("Content-Type", "application/x-ndjson")
				switch mode {
				case "redirect":
					w.Header().Set("Location", testPath)
					w.WriteHeader(307)
					return
				case "oversize":
					fmt.Fprintln(w, strings.Repeat("a", 70))
					return
				case "missing delimiter":
					io.WriteString(w, "{}")
					return
				case "duplicate content type":
					w.Header().Add("Content-Type", "application/x-ndjson")
					fmt.Fprintln(w, "{}")
					return
				}
				for i := 1; i <= 2; i++ {
					fmt.Fprintf(w, "%d\n", i)
					if http.NewResponseController(w).Flush() != nil {
						return
					}
					if line, err := in.ReadString('\n'); err != nil || line != "true\n" {
						return
					}
					acks.Add(1)
				}
				if mode == "lost response" {
					return
				}
				fmt.Fprintln(w, "{}")
				if mode == "extra" {
					fmt.Fprintln(w, "{}")
				}
			})
			cfg.MinTLSVersion = tls.VersionTLS13
			cfg.RequireHTTP2 = true
			cfg.CancelDialWithRequest = true
			cfg.Timeout = 3 * time.Second
			c, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			n := 0
			denied := errors.New("active revision changed")
			err = c.ExchangeLines(ctx, []byte("{}"), func(line []byte) ([]byte, error) {
				n++
				if string(line) == "{}" && n == 3 {
					return nil, nil
				}
				if string(line) != fmt.Sprint(n) {
					return nil, ErrInvalidResponse
				}
				if n == 2 && mode == "revoked" {
					return nil, denied
				}
				if n == 2 && mode == "cancel" {
					cancel()
				}
				return []byte("true"), nil
			})
			if (err == nil) != (mode == "ok") || calls.Load() != 1 || mode == "ok" && (n != 3 || acks.Load() != 2) || mode == "revoked" && (!errors.Is(err, denied) || acks.Load() != 1) {
				t.Fatalf("%s: err %v calls %d messages %d acknowledgements %d", mode, err, calls.Load(), n, acks.Load())
			}
		})
	}
}
func TestExchangeLinesRejectsNonDuplexAndOversizedOpening(t *testing.T) {
	cfg := testOwnerConfig(t, func(http.ResponseWriter, *http.Request) { t.Error("unvalidated request was sent") })
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, first := range []string{"", "a\nb", "one\rtwo", strings.Repeat("a", cfg.RequestLimit), "{}"} {
		if err := c.ExchangeLines(t.Context(), []byte(first), func([]byte) ([]byte, error) { return nil, nil }); err == nil {
			t.Fatal("accepted unbounded or non-duplex exchange")
		}
	}
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ownerhttp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"time"
)

// ExchangeLines runs one bounded, non-replayable HTTP/2 transaction. A peer
// requesting a side effect can check current authority over the same connection.
// The callback returns a single JSON line without its delimiter, or nil for
// the final reply. The caller owns the closed schema of each message.
func (c *Client) ExchangeLines(ctx context.Context, first []byte, answer func([]byte) ([]byte, error)) error {
	if c == nil || ctx == nil || answer == nil || !validOwnerLine(first, c.requestLimit) {
		return ErrInvalidRequest
	}
	if _, ok := c.http.Transport.(*ownerSingleConnTransport); !ok {
		return ErrInvalidConfig
	}
	ctx, cancel := context.WithTimeout(ctx, c.http.Timeout)
	defer cancel()
	reader, writer := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	// In particular, unblock a write if a peer stops reading while the
	// authenticated connection is being closed or a deadline elapses.
	stop := context.AfterFunc(ctx, func() { _ = reader.CloseWithError(ErrUnavailable) })
	defer stop()
	initial := append(bytes.Clone(first), '\n')
	body := &ownerStreamBody{Reader: io.MultiReader(bytes.NewReader(initial), reader), Closer: reader}
	req, err := http.NewRequestWithContext(c.requestContext(ctx), http.MethodPost, c.endpoint, body)
	if err != nil {
		return ErrInvalidRequest
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	req.Header.Set("Accept", "application/x-ndjson")
	resp, err := c.http.Do(req)
	if err != nil {
		return ErrUnavailable
	}
	defer resp.Body.Close()
	if resp.ProtoMajor != 2 || resp.StatusCode != http.StatusOK || resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 ||
		len(resp.Header.Values("Content-Type")) != 1 || resp.Header.Get("Content-Type") != "application/x-ndjson" ||
		len(resp.Header.Values("Content-Encoding")) != 0 || len(resp.Trailer) != 0 {
		return ErrInvalidResponse
	}
	left := c.requestLimit - len(initial)
	remaining := c.responseLimit
	in := bufio.NewReaderSize(io.LimitReader(resp.Body, int64(remaining)+1), min(remaining+1, 32<<10))
	for {
		raw, err := in.ReadSlice('\n')
		if err != nil || len(raw) > remaining || !validOwnerLine(raw[:len(raw)-1], remaining) {
			clear(raw)
			return ErrInvalidResponse
		}
		remaining -= len(raw)
		if ctx.Err() != nil || !PeerValidAt(*resp.TLS, time.Now()) {
			clear(raw)
			return ErrUnavailable
		}
		line := bytes.Clone(raw[:len(raw)-1])
		clear(raw)
		next, err := answer(line)
		if err != nil {
			return err
		}
		if next == nil {
			_ = writer.Close()
			if _, err := in.ReadByte(); err != io.EOF || len(resp.Trailer) != 0 || ctx.Err() != nil {
				return ErrInvalidResponse
			}
			return nil
		}
		if !validOwnerLine(next, left) {
			return ErrInvalidRequest
		}
		if ctx.Err() != nil || !PeerValidAt(*resp.TLS, time.Now()) {
			return ErrUnavailable
		}
		if _, err = writer.Write(append(bytes.Clone(next), '\n')); err != nil {
			return ErrUnavailable
		}
		left -= len(next) + 1
	}
}

type ownerStreamBody struct {
	io.Reader
	io.Closer
}

func validOwnerLine(line []byte, budget int) bool {
	return len(line) > 0 && len(line) < budget && !bytes.ContainsAny(line, "\r\n")
}

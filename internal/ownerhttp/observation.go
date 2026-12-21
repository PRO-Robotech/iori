// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ownerhttp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/PRO-Robotech/corelib/backoff"
)

const (
	observationMediaType = "application/x-ndjson"
	observationOpening   = `{"pull":true}`
	observationIdle      = `{"idle":true}`
	observationReceipt   = `{"received":true}`

	observationSize       = 4 << 10
	observationIntentSize = observationSize + 64
	observationLimit      = 32
	observationOpenWait   = 3 * time.Second
	observationIdleWait   = 30 * time.Second
	observationWorkTime   = 10 * time.Second
	observationStreamTime = observationOpenWait + observationIdleWait + observationWorkTime + 2*time.Second
)

// ObservationQueue hands an observation to one authenticated pull stream. Its
// lifetime is bound to the endpoint context. A lost stream ends the observation.
type ObservationQueue struct {
	ctx     context.Context
	waiting chan *observationWork
	jobs    chan struct{}
	streams chan struct{}
}

type observationWork struct {
	ctx      context.Context
	request  []byte
	response chan []byte
}

// NewObservationQueue binds a bounded queue to the lifetime of the listener.
func NewObservationQueue(ctx context.Context) *ObservationQueue {
	return &ObservationQueue{
		ctx: ctx, waiting: make(chan *observationWork),
		jobs: make(chan struct{}, observationLimit), streams: make(chan struct{}, maxOwnerConnections),
	}
}

// Observe sends one JSON object of at most 4096 bytes to a waiting observer
// and returns one JSON object. The caller validates the application schemas.
// The total time spent waiting and exchanging is at most ten seconds.
func (q *ObservationQueue) Observe(ctx context.Context, request []byte) ([]byte, error) {
	if !validObservationBody(request) {
		return nil, ErrInvalidRequest
	}
	if q.ctx.Err() != nil || ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	select {
	case q.jobs <- struct{}{}:
		defer func() { <-q.jobs }()
	default:
		return nil, ErrUnavailable
	}

	ctx, cancel := context.WithTimeout(ctx, observationWorkTime)
	defer cancel()
	deadline, _ := ctx.Deadline()
	work := &observationWork{ctx: ctx, request: bytes.Clone(request), response: make(chan []byte, 1)}
	select {
	case <-q.ctx.Done():
		return nil, ErrUnavailable
	case <-ctx.Done():
		return nil, ErrUnavailable
	case q.waiting <- work:
	}
	select {
	case <-q.ctx.Done():
	case <-ctx.Done():
	case result := <-work.response:
		if result != nil && ctx.Err() == nil && q.ctx.Err() == nil && time.Now().Before(deadline) {
			return result, nil
		}
	}
	return nil, ErrUnavailable
}

// ServeHTTP serves one reverse observation exchange. The enclosing listener
// authenticates the exact controller peer and checks the endpoint path.
func (q *ObservationQueue) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !ValidExchangeRequest(r) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if !PeerValidAt(*r.TLS, time.Now()) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	select {
	case q.streams <- struct{}{}:
		defer func() { <-q.streams }()
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if q.ctx.Err() != nil || r.Context().Err() != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}

	control := http.NewResponseController(w)
	if control.SetReadDeadline(time.Now().Add(observationOpenWait)) != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	stop := context.AfterFunc(q.ctx, func() { _ = r.Body.Close() })
	defer stop()
	in := bufio.NewReaderSize(r.Body, observationSize+1)
	line, err := in.ReadSlice('\n')
	if err != nil || string(line) != observationOpening+"\n" || in.Buffered() != 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	// Idle observers wait for either a job or the poll timer before reading or
	// writing again. Clear the opening and listener-wide stream deadlines.
	if !observationDeadlines(control, time.Time{}) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}

	idle := time.NewTimer(observationIdleWait)
	defer idle.Stop()
	select {
	case <-r.Context().Done():
	case <-q.ctx.Done():
	case <-idle.C:
		q.endIdleObservation(w, r, control, in)
	case work := <-q.waiting:
		q.serveObservation(w, r, control, in, work)
	}
}

// ValidExchangeRequest checks the transport envelope for ExchangeLines.
// Each endpoint must authenticate its peer and limit the number and size of its frames.
func ValidExchangeRequest(r *http.Request) bool {
	if r.Method != http.MethodPost || r.ProtoMajor != 2 || r.TLS == nil ||
		r.TLS.Version != tls.VersionTLS13 || r.TLS.NegotiatedProtocol != "h2" ||
		r.Body == nil || r.ContentLength != -1 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 {
		return false
	}
	for key := range r.Header {
		switch key {
		case "Accept", "Content-Type", "User-Agent":
		default:
			return false
		}
	}
	return len(r.Header.Values("Accept")) == 1 && r.Header.Get("Accept") == observationMediaType &&
		len(r.Header.Values("Content-Type")) == 1 && r.Header.Get("Content-Type") == observationMediaType
}

func (q *ObservationQueue) endIdleObservation(w http.ResponseWriter, r *http.Request, control *http.ResponseController, in *bufio.Reader) {
	deadline := time.Now().Add(observationOpenWait)
	if q.ctx.Err() != nil || r.Context().Err() != nil || !PeerValidAt(*r.TLS, time.Now()) ||
		!observationDeadlines(control, deadline) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", observationMediaType)
	w.Header().Set("Cache-Control", "no-store")
	if !writeObservationLine(w, control, []byte(observationIdle)) || !observationEOF(r, in) ||
		q.ctx.Err() != nil || !time.Now().Before(deadline) || !PeerValidAt(*r.TLS, time.Now()) {
		panic(http.ErrAbortHandler)
	}
}

func (q *ObservationQueue) serveObservation(w http.ResponseWriter, r *http.Request, control *http.ResponseController, in *bufio.Reader, work *observationWork) {
	var response []byte
	defer func() { work.response <- response }()
	deadline, _ := work.ctx.Deadline()
	if !q.observationFresh(r, work.ctx, deadline) || !observationDeadlines(control, deadline) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	stop := context.AfterFunc(work.ctx, func() { _ = r.Body.Close() })
	defer stop()
	w.Header().Set("Content-Type", observationMediaType)
	w.Header().Set("Cache-Control", "no-store")
	if !writeObservationLine(w, control, encodeObservationIntent(deadline, work.request)) {
		panic(http.ErrAbortHandler)
	}
	line, err := in.ReadSlice('\n')
	if err != nil || !validObservationBody(line[:len(line)-1]) ||
		!q.observationFresh(r, work.ctx, deadline) {
		panic(http.ErrAbortHandler)
	}
	result := bytes.Clone(line[:len(line)-1])
	// The receipt asks ExchangeLines to close the upload. The observer then
	// expects server EOF, which we only send after validating request EOF.
	if !writeObservationLine(w, control, []byte(observationReceipt)) || !observationEOF(r, in) ||
		!q.observationFresh(r, work.ctx, deadline) {
		panic(http.ErrAbortHandler)
	}
	response = result
}

func (q *ObservationQueue) observationFresh(r *http.Request, work context.Context, deadline time.Time) bool {
	now := time.Now()
	return q.ctx.Err() == nil && r.Context().Err() == nil && work.Err() == nil &&
		now.Before(deadline) && PeerValidAt(*r.TLS, now)
}

func observationDeadlines(control *http.ResponseController, deadline time.Time) bool {
	return control.SetReadDeadline(deadline) == nil && control.SetWriteDeadline(deadline) == nil
}

func writeObservationLine(w http.ResponseWriter, control *http.ResponseController, line []byte) bool {
	_, err := w.Write(append(line, '\n'))
	return err == nil && control.Flush() == nil
}

func observationEOF(r *http.Request, in *bufio.Reader) bool {
	_, err := in.ReadByte()
	return err == io.EOF && len(r.Trailer) == 0 && r.Context().Err() == nil
}

func validObservationBody(raw []byte) bool {
	if !validOwnerLine(raw, observationSize+1) || !utf8.Valid(raw) {
		return false
	}
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) != 0 && trimmed[0] == '{' && json.Valid(raw)
}

// The intent is [deadline-unix-nanoseconds, request-object]. The closed
// two-element envelope keeps the application JSON independent of the transport.
func encodeObservationIntent(deadline time.Time, request []byte) []byte {
	line := make([]byte, 0, len(request)+32)
	line = strconv.AppendInt(append(line, '['), deadline.UnixNano(), 10)
	return append(append(append(line, ','), request...), ']')
}

func decodeObservationIntent(line []byte, now time.Time) (time.Time, []byte, bool) {
	var parts []json.RawMessage
	var until int64
	if !validOwnerLine(line, observationIntentSize+1) || json.Unmarshal(line, &parts) != nil ||
		len(parts) != 2 || json.Unmarshal(parts[0], &until) != nil || !validObservationBody(parts[1]) {
		return time.Time{}, nil, false
	}
	deadline := time.Unix(0, until)
	if !now.Before(deadline) {
		return time.Time{}, nil, false
	}
	// The API deadline is authoritative. Also bound the local callback when
	// the peers' clocks differ.
	if maximum := now.Add(observationWorkTime); maximum.Before(deadline) {
		deadline = maximum
	}
	return deadline, parts[1], true
}

// RunObserver keeps up to concurrency outbound mTLS HTTP/2 pull exchanges.
// The supplied profile binds the endpoint and peers. Pulls use a 45-second
// timeout and fixed framing limits. The callback must honor its context.
func RunObserver(ctx context.Context, profile Config, concurrency int, observe func(context.Context, []byte) ([]byte, error)) error {
	if concurrency < 1 || concurrency > maxOwnerConnections || observe == nil ||
		profile.ConnectionLimit > maxOwnerConnections ||
		(profile.ConnectionLimit != 0 && concurrency > profile.ConnectionLimit) {
		return ErrInvalidConfig
	}
	profile.RequireHTTP2 = true
	profile.MinTLSVersion = tls.VersionTLS13
	profile.CancelDialWithRequest = true
	profile.ConnectionLimit = concurrency
	profile.Timeout = observationStreamTime
	profile.RequestLimit = len(observationOpening) + observationSize + 2
	profile.ResponseLimit = observationIntentSize + len(observationReceipt) + 2
	client, err := New(profile)
	if err != nil {
		return err
	}
	var workers sync.WaitGroup
	for range concurrency {
		workers.Go(func() { client.observationLoop(ctx, observe) })
	}
	workers.Wait()
	return ctx.Err()
}

func (c *Client) observationLoop(ctx context.Context, observe func(context.Context, []byte) ([]byte, error)) {
	failures := backoff.ExponentialBackoffBuilder().WithInitialInterval(250 * time.Millisecond).
		WithMaxInterval(2 * time.Second).WithMaxElapsedThreshold(0).Build()
	for ctx.Err() == nil {
		if c.pullObservation(ctx, observe) == nil {
			failures.Reset()
			continue
		}
		timer := time.NewTimer(failures.NextBackOff())
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (c *Client) pullObservation(ctx context.Context, observe func(context.Context, []byte) ([]byte, error)) error {
	ctx, cancel := context.WithTimeout(ctx, observationStreamTime)
	defer cancel()
	// HTTP/2 aborts the still-open upload when the peer resets the stream.
	// Propagate that write failure while ExchangeLines is in the callback.
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			if info.Err != nil {
				cancel()
			}
		},
	})
	var work context.Context
	var workDeadline time.Time
	var finishWork func()
	defer func() {
		if finishWork != nil {
			finishWork()
		}
	}()
	err := c.ExchangeLines(ctx, []byte(observationOpening), func(line []byte) ([]byte, error) {
		if work != nil {
			if string(line) == observationReceipt && work.Err() == nil && time.Now().Before(workDeadline) {
				return nil, nil
			}
			return nil, ErrUnavailable
		}
		if string(line) == observationIdle {
			return nil, nil
		}
		deadline, request, ok := decodeObservationIntent(line, time.Now())
		if !ok {
			return nil, ErrUnavailable
		}
		workDeadline = deadline
		var stopWork context.CancelFunc
		work, stopWork = context.WithDeadline(ctx, deadline)
		stopExchange := context.AfterFunc(work, cancel)
		finishWork = func() {
			stopExchange()
			stopWork()
		}
		if work.Err() != nil {
			return nil, ErrUnavailable
		}
		response, err := observe(work, request)
		if err != nil || work.Err() != nil || !validObservationBody(response) {
			return nil, ErrUnavailable
		}
		return response, nil
	})
	if work != nil && (work.Err() != nil || !time.Now().Before(workDeadline)) {
		return ErrUnavailable
	}
	return err
}

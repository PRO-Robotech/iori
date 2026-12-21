// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

// Bind one HTTP/2 exchange to one local control stream. Only the serving
// goroutine touches the HTTP request and response.
func (a *workloadObservationAPI) serveDatabaseLogin(w http.ResponseWriter, r *http.Request) {
	if a.databaseComponent == "" || a.tasks == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if !ownerhttp.ValidExchangeRequest(r) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	control := http.NewResponseController(w)
	if control.SetReadDeadline(time.Now().Add(workloadFactLifetime)) != nil || a.lifetime.Err() != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	reader := bufio.NewReaderSize(r.Body, databaseLoginRequestLimit+1)
	line, err := reader.ReadSlice('\n')
	var intent databaseLoginIntent
	if err != nil || reader.Buffered() != 0 || !decodeDatabaseOwnerPacket(line[:len(line)-1], &intent) ||
		!intent.valid(a.scope, a.databaseComponent, time.Now()) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	intentHash := sha256.Sum256(line[:len(line)-1])
	raw, err := json.Marshal(infrastructureRequest{Operation: controlDatabaseLogin, DatabaseLogin: &intent})
	if err != nil || control.SetReadDeadline(intent.Deadline) != nil || control.SetWriteDeadline(intent.Deadline) != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), intent.Deadline)
	defer cancel()
	stop := context.AfterFunc(a.lifetime, cancel)
	defer stop()
	challenges := make(chan [32]byte)
	proofs := make(chan databaseLoginProof)
	result := make(chan []byte)
	go func() {
		reply, err := a.tasks.Exchange(ctx, raw, func(call context.Context, installation string, challenge [32]byte) (string, time.Time, time.Time, error) {
			if installation != a.scope.Installation || challenge == ([32]byte{}) {
				return "", time.Time{}, time.Time{}, dborderowner.ErrDenied
			}
			select {
			case challenges <- challenge:
			case <-call.Done():
				return "", time.Time{}, time.Time{}, call.Err()
			case <-ctx.Done():
				return "", time.Time{}, time.Time{}, ctx.Err()
			}
			select {
			case proof := <-proofs:
				return string(proof.Signature), proof.IssuedAt, proof.ValidUntil, nil
			case <-call.Done():
				return "", time.Time{}, time.Time{}, call.Err()
			case <-ctx.Done():
				return "", time.Time{}, time.Time{}, ctx.Err()
			}
		})
		if err != nil {
			clear(reply)
			reply = nil
		}
		select {
		case result <- reply:
		case <-ctx.Done():
			clear(reply)
		}
	}()
	var nonce [32]byte
	select {
	case nonce = <-challenges:
	case early := <-result:
		clear(early)
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	case <-ctx.Done():
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	current := func() bool {
		return ctx.Err() == nil && a.lifetime.Err() == nil && ownerhttp.PeerValidAt(*r.TLS, time.Now())
	}
	write := func(raw []byte) bool {
		if !current() {
			return false
		}
		_, err := w.Write(raw)
		if err == nil {
			_, err = w.Write([]byte{'\n'})
		}
		return err == nil && control.Flush() == nil
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	challenge, err := json.Marshal(databaseLoginChallenge{IntentSHA256: intentHash, Challenge: nonce})
	if err != nil || !write(challenge) {
		return
	}
	var proof databaseLoginProof
	line, err = reader.ReadSlice('\n')
	if err != nil || !current() || reader.Buffered() != 0 || !decodeDatabaseOwnerPacket(line[:len(line)-1], &proof) {
		return
	}
	request, err := intent.bind(nonce, proof)
	if err != nil {
		return
	}
	select {
	case proofs <- proof:
	case <-ctx.Done():
		return
	}
	select {
	case reply := <-result:
		defer clear(reply)
		var decoded databaseLoginReply
		defer func() { clear(decoded.Value) }()
		if !decoded.decode(reply, request, time.Now()) || !write(reply) {
			return
		}
		// The client closes its upload after the one reply. Reject extra frames.
		if _, err = reader.ReadByte(); err != io.EOF || len(r.Trailer) != 0 || !current() {
			panic(http.ErrAbortHandler)
		}
	case <-ctx.Done():
		return
	}
}

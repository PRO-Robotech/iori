// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const (
	cnpgKindGuardPath       = assignmentDatabaseAuditPath + "/writer-guard"
	cnpgKindGuardLimit      = 5 << 20
	cnpgKindReaderURI       = "spiffe://iori-kind.local/ns/prt-iori/sa/iori-controller-cnpg-audit-reader"
	cnpgKindReaderServerURI = "spiffe://iori-kind.local/owners/iori-cnpg-qualification-capture"
	cnpgKindReaderOrigin    = "https://iori-cnpg-qualification-capture.prt-cnpg.svc.cluster.local:18447"
)

type cnpgKindGuardRequest struct {
	Version  int                              `json:"version"`
	Receipts []dbordereffect.CNPGGuardReceipt `json:"receipts,omitempty"`
}

type cnpgKindGuardResponse struct {
	Version   int                                       `json:"version"`
	Challenge *dbordereffect.CNPGGuardChallenge         `json:"challenge,omitempty"`
	Signed    *dbordereffect.CNPGSignedWriterGuardLease `json:"signed,omitempty"`
}

// Only the enrolled controller can access the witness. Confirm checks the
// signature, all three proofs and a fresh webhook inventory on every use.
type cnpgKindGuardService struct {
	open    func(context.Context) (*dbordereffect.CNPGGuardWitness, error)
	mu      sync.Mutex
	witness *dbordereffect.CNPGGuardWitness
	cached  []byte
	refresh time.Time
}

func (s *cnpgKindGuardService) exchange(ctx context.Context, request cnpgKindGuardRequest) ([]byte, error) {
	if s == nil || s.open == nil || ctx == nil || ctx.Err() != nil || !s.mu.TryLock() {
		return nil, dborderowner.ErrUnavailable
	}
	defer s.mu.Unlock()
	if request.Version != 1 {
		return nil, dborderowner.ErrInvalid
	}
	if len(request.Receipts) == 0 {
		if time.Now().Before(s.refresh) && len(s.cached) > 0 {
			return s.cached, nil
		}
		if s.witness == nil {
			witness, err := s.open(ctx)
			if err != nil || witness == nil {
				return nil, dborderowner.ErrUnavailable
			}
			s.witness = witness
		}
		challenge, err := s.witness.Begin(ctx)
		if err != nil {
			return nil, err
		}
		return json.Marshal(cnpgKindGuardResponse{Version: 1, Challenge: &challenge})
	}
	if s.witness == nil {
		return nil, dborderowner.ErrDenied
	}
	proof, err := s.witness.Finish(ctx, request.Receipts)
	if err != nil {
		return nil, err
	}
	wire, err := json.Marshal(cnpgKindGuardResponse{Version: 1, Signed: &proof})
	if err != nil || len(wire) > cnpgKindGuardLimit || ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	s.cached, s.refresh = wire, proof.Lease.ValidUntil.Add(-30*time.Second)
	return wire, nil
}

func (s *cnpgKindGuardService) serve(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || !ownerhttp.PeerValidAt(*r.TLS, time.Now()) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	var request cnpgKindGuardRequest
	if !readCNPGNativeAuditPacket(w, r, &request) {
		return
	}
	if request.Version != 1 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	wire, err := s.exchange(r.Context(), request)
	if err != nil || r.Context().Err() != nil || !ownerhttp.PeerValidAt(*r.TLS, time.Now()) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(wire)
}

type cnpgKindGuardPost func(context.Context, []byte) ([]byte, error)
type cnpgKindGuardProbe func(context.Context, dbordereffect.CNPGGuardChallenge) ([]dbordereffect.CNPGGuardReceipt, error)

func readCNPGKindLease(ctx context.Context, post cnpgKindGuardPost, probe cnpgKindGuardProbe) (dbordereffect.CNPGSignedWriterGuardLease, error) {
	var empty dbordereffect.CNPGSignedWriterGuardLease
	request := cnpgKindGuardRequest{Version: 1}
	for attempt := 0; attempt < 2; attempt++ {
		if ctx.Err() != nil {
			return empty, dborderowner.ErrUnavailable
		}
		payload, err := json.Marshal(request)
		if err != nil || len(payload) > assignmentDatabaseAuditLimit {
			return empty, dborderowner.ErrInvalid
		}
		raw, err := post(ctx, payload)
		if err != nil || ctx.Err() != nil || len(raw) > cnpgKindGuardLimit {
			return empty, dborderowner.ErrUnavailable
		}
		var result cnpgKindGuardResponse
		if !decodeDatabaseOwnerPacket(raw, &result) || result.Version != 1 || (result.Challenge == nil) == (result.Signed == nil) {
			return empty, dborderowner.ErrDenied
		}
		if result.Signed != nil {
			return *result.Signed, nil
		}
		if attempt != 0 {
			return empty, dborderowner.ErrDenied
		}
		request.Receipts, err = probe(ctx, *result.Challenge)
		if err != nil {
			return empty, err
		}
		if len(request.Receipts) != 3 {
			return empty, dborderowner.ErrDenied
		}
	}
	return empty, dborderowner.ErrUnavailable
}

func (p *cnpgKindGuardEnrollment) leaseReader(cfg dbordereffect.CNPGWriterGuardConfig, caFile string) (dbordereffect.ReadCNPGWriterGuardLease, error) {
	if p.Reader.Owner.Origin != cnpgKindReaderOrigin || p.Reader.Owner.PeerURI != cnpgKindReaderServerURI {
		return nil, dborderowner.ErrInvalid
	}
	pin, err := databaseDirectoryPeerFingerprint(p.Reader.Owner.PeerURI, p.Reader.PeerSPKISHA256)
	if err != nil {
		return nil, err
	}
	transport, ident, err := loadV2ControllerEndpoint(p.Reader.Owner, cfg.Timeout)
	if err != nil || ident.ClientURI != cnpgKindReaderURI || pin == sha256.Sum256(transport.ClientCertificate.Leaf.RawSubjectPublicKeyInfo) {
		return nil, dborderowner.ErrDenied
	}
	transport.PeerSPKISHA256 = pin
	transport.MinTLSVersion = tls.VersionTLS13
	transport.CancelDialWithRequest = true
	transport.Path = cnpgKindGuardPath
	transport.RequestLimit, transport.ResponseLimit = assignmentDatabaseAuditLimit, cnpgKindGuardLimit
	client, err := ownerhttp.New(transport)
	if err != nil {
		return nil, err
	}
	token := effectTokenFile(databaseControllerMount+"effect-token", true)
	prober, err := dbordereffect.NewCNPGGuardProber(cfg, p.Profile, caFile, func(ctx context.Context, namespace dbordereffect.NamespaceTarget, writer dbordereffect.WriterIdentity) (string, error) {
		if namespace != cfg.Namespace || writer != cfg.Writer {
			return "", dborderowner.ErrDenied
		}
		return token(ctx)
	})
	if err != nil {
		return nil, err
	}
	return boundedCNPGKindLeaseReader(cfg.Timeout, client.Post, prober.Probe), nil
}

// Database availability probes have a 3s deadline. One evidence collection
// includes the entire 3s audit clock margin as well as two independent fence
// reads. Keep only this bounded, dry-run exchange alive for the next caller.
// The controller still checks the signed lease and current VWC synchronously.
func boundedCNPGKindLeaseReader(budget time.Duration, post cnpgKindGuardPost, probe cnpgKindGuardProbe) dbordereffect.ReadCNPGWriterGuardLease {
	type exchange struct {
		done   chan struct{}
		signed dbordereffect.CNPGSignedWriterGuardLease
		err    error
	}
	var mu sync.Mutex
	var running *exchange
	return func(ctx context.Context) (dbordereffect.CNPGSignedWriterGuardLease, error) {
		if ctx == nil || ctx.Err() != nil {
			return dbordereffect.CNPGSignedWriterGuardLease{}, dborderowner.ErrUnavailable
		}
		mu.Lock()
		active := running
		if active == nil {
			active = &exchange{done: make(chan struct{})}
			running = active
			go func() {
				call, cancel := context.WithTimeout(context.Background(), budget)
				defer cancel()
				active.signed, active.err = readCNPGKindLease(call, post, probe)
				mu.Lock()
				running = nil
				close(active.done)
				mu.Unlock()
			}()
		}
		mu.Unlock()
		select {
		case <-ctx.Done():
			return dbordereffect.CNPGSignedWriterGuardLease{}, dborderowner.ErrUnavailable
		case <-active.done:
			if ctx.Err() != nil {
				return dbordereffect.CNPGSignedWriterGuardLease{}, dborderowner.ErrUnavailable
			}
			return active.signed, active.err
		}
	}
}

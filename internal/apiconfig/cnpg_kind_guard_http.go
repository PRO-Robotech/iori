// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	cnpgKindReaderURI       = dbordereffect.CNPGKindWriterGuardReaderURI
	cnpgKindReaderServerURI = "spiffe://iori-kind.local/owners/iori-cnpg-qualification-capture"
	cnpgKindReaderOrigin    = "https://iori-cnpg-qualification-capture.prt-cnpg.svc.cluster.local:18447"
)

type cnpgKindGuardProbe func(context.Context, dbordereffect.CNPGGuardChallenge) ([]dbordereffect.CNPGGuardReceipt, error)

func readCNPGKindLease(ctx context.Context, call cnpgGuardStateCall, probe cnpgKindGuardProbe) (dbordereffect.CNPGSignedWriterGuardLease, error) {
	var empty dbordereffect.CNPGSignedWriterGuardLease
	claim, err := uuid.NewRandom()
	if err != nil {
		return empty, dborderowner.ErrUnavailable
	}
	for ctx.Err() == nil {
		state, err := call(ctx, cnpgGuardStateRequest{Action: "read"})
		if err == nil && state.Signed != nil {
			return currentCNPGKindSignedLease(state)
		}
		if err == nil && state.Challenge == nil && !state.Requested {
			_, _ = call(ctx, cnpgGuardStateRequest{Action: "request"})
		}
		if err == nil && state.Challenge != nil && !state.Claimed {
			if !validCNPGGuardChallenge(state.Challenge, state.ExchangeID, time.Now()) {
				return empty, dborderowner.ErrDenied
			}
			err = submitCNPGGuardReceipts(ctx, call, probe, state, claim.String())
			if err != nil && !errors.Is(err, store.ErrCNPGKindWriterGuardConflict) {
				return empty, err
			}
		}
		waitCNPGGuard(ctx, cnpgKindGuardPoll)
	}
	return empty, dborderowner.ErrUnavailable
}

func currentCNPGKindSignedLease(state cnpgGuardStateResponse) (dbordereffect.CNPGSignedWriterGuardLease, error) {
	if state.Signed == nil || state.Challenge != nil || !jwsv1.ValidJTI(state.ExchangeID) ||
		state.ExchangeID != state.Signed.Lease.Probes[0].Nonce ||
		!time.Now().Add(2*time.Second).Before(state.Signed.Lease.ValidUntil) {
		return dbordereffect.CNPGSignedWriterGuardLease{}, dborderowner.ErrDenied
	}
	return state.Signed.WithLiveWitness(state.WitnessUntil)
}

func submitCNPGGuardReceipts(ctx context.Context, call cnpgGuardStateCall, probe cnpgKindGuardProbe,
	state cnpgGuardStateResponse, claim string,
) error {
	ctx, cancel := context.WithDeadline(ctx, state.Challenge.ExpiresAt)
	defer cancel()
	packet := cnpgGuardStateRequest{Action: "claim", ExchangeID: state.ExchangeID, Claim: claim}
	// A lost reply can be retried exactly. Only a WAL-confirmed claim permits
	// sending the probes. Another writer replica cannot claim this challenge.
	for {
		_, err := call(ctx, packet)
		if err == nil {
			break
		}
		if errors.Is(err, store.ErrCNPGKindWriterGuardConflict) || !waitCNPGGuard(ctx, cnpgKindGuardPoll) {
			return err
		}
	}
	receipts, err := probe(ctx, *state.Challenge)
	if err != nil || !validCNPGGuardReceipts(receipts, state.ExchangeID, time.Now()) {
		return dborderowner.ErrDenied
	}
	packet.Action, packet.Receipts = "receipts", receipts
	for {
		_, err := call(ctx, packet)
		if err == nil || errors.Is(err, store.ErrCNPGKindWriterGuardConflict) || !waitCNPGGuard(ctx, cnpgKindGuardPoll) {
			return err
		}
	}
}

func (p *cnpgKindGuardEnrollment) centralServerPinReader(api dbordereffect.CNPGWriterGuardAPIServer, caFile, tokenFile string) (func(context.Context) (string, error), error) {
	roots, err := LoadRoots(caFile)
	if err != nil {
		return nil, err
	}
	return p.centralServerPinReaderWithRoots(api, caFile, tokenFile, roots)
}

func (p *cnpgKindGuardEnrollment) centralServerPinReaderWithRoots(api dbordereffect.CNPGWriterGuardAPIServer,
	caFile, tokenFile string, roots *x509.CertPool,
) (func(context.Context) (string, error), error) {
	if roots == nil || p.Reader.Origin != cnpgKindWriterFenceOrigin || p.Reader.PeerURI != cnpgKindWriterFenceServer ||
		!jwsv1.ValidJTI(api.UID) || !jwsv1.ValidJTI(p.ClientPinsUID) || p.ClientPinsUID == api.UID ||
		p.Reader.TLS.CertificateFile != "/var/run/iori/database-qualification/audit-reader.crt" ||
		p.Reader.TLS.KeyFile != "/var/run/iori/database-qualification/audit-reader.key" {
		return nil, dborderowner.ErrInvalid
	}
	pinsUID := p.ClientPinsUID
	transport, err := dbordereffect.NewCNPGKubernetesTransport(caFile, roots, api.SPKISHA256)
	if err != nil {
		return nil, err
	}
	kube := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	readToken := effectTokenFile(tokenFile, true)
	return func(ctx context.Context) (string, error) {
		token, err := readToken(ctx)
		if err != nil {
			return "", err
		}
		record, err := readCNPGKindSealedConfigMap(ctx, kube, api.Origin, token, cnpgKindGuardPinsRecord)
		if err != nil || record.Metadata.UID != pinsUID || len(record.Data) != 5 {
			return "", dborderowner.ErrUnavailable
		}
		return record.Data[kindQualificationTargetServerPin], nil
	}, nil
}

func (p *cnpgKindGuardEnrollment) leaseReader(cfg dbordereffect.CNPGWriterGuardConfig, caFile, tokenFile string, roots *x509.CertPool) (dbordereffect.ReadCNPGWriterGuardLease, error) {
	call, probe, err := p.guardExchange(cfg, caFile, tokenFile, roots)
	if err != nil {
		return nil, err
	}
	return boundedCNPGKindLeaseReader(cfg.Timeout, call, probe), nil
}

func (p *cnpgKindGuardEnrollment) guardExchange(cfg dbordereffect.CNPGWriterGuardConfig, caFile, tokenFile string, roots *x509.CertPool) (cnpgGuardStateCall, cnpgKindGuardProbe, error) {
	getPin, err := p.centralServerPinReaderWithRoots(cfg.APIServer, caFile, tokenFile, roots)
	if err != nil {
		return nil, nil, err
	}
	token := effectTokenFile(databaseControllerMount+"effect-token", true)
	prober, err := dbordereffect.NewCNPGGuardProber(cfg, p.Profile.plan(), caFile, roots, func(ctx context.Context, namespace dbordereffect.NamespaceTarget, writer dbordereffect.WriterIdentity) (string, error) {
		if namespace != cfg.Namespace || writer != cfg.Writer {
			return "", dborderowner.ErrDenied
		}
		return token(ctx)
	})
	if err != nil {
		return nil, nil, err
	}
	// The initial read constructs the pinned client before a renewal can
	// start. Later reads and the one in-flight renewal share the transport.
	var admitted string
	var client cnpgGuardStateCall
	call := func(ctx context.Context, req cnpgGuardStateRequest) (cnpgGuardStateResponse, error) {
		if client == nil {
			pin, err := getPin(ctx)
			if err != nil {
				return cnpgGuardStateResponse{}, err
			}
			current, err := newCNPGGuardStateClient(AssignmentDatabaseQualificationEndpoint{Owner: p.Reader, PeerSPKISHA256: pin}, cnpgKindReaderURI)
			if err != nil {
				return cnpgGuardStateResponse{}, err
			}
			admitted, client = pin, current
		}
		reply, err := client(ctx, req)
		if err != nil || reply.Signed == nil {
			return reply, err
		}
		pin, err := getPin(ctx)
		if err != nil || pin != admitted {
			return cnpgGuardStateResponse{}, dborderowner.ErrDenied
		}
		return reply, nil
	}
	return call, prober.Probe, nil
}

// A readiness check only reads the current lease. The controller may prepare
// its successor concurrently. All fields are owned by the reconciliation loop,
// including the channel used to join its one in-flight renewal on shutdown.
type cnpgKindOfferGuard struct {
	call  cnpgGuardStateCall
	probe cnpgKindGuardProbe

	budget       time.Duration
	retryAt      time.Time
	needsRenewal bool
	renewFrom    string
	running      <-chan time.Time
}

func (g *cnpgKindOfferGuard) leaseReader(p *cnpgKindGuardEnrollment, cfg dbordereffect.CNPGWriterGuardConfig, caFile, tokenFile string, roots *x509.CertPool) (dbordereffect.ReadCNPGWriterGuardLease, error) {
	call, probe, err := p.guardExchange(cfg, caFile, tokenFile, roots)
	if err != nil {
		return nil, err
	}
	g.call, g.probe, g.budget = call, probe, cfg.Timeout
	return g.readLease, nil
}

func (g *cnpgKindOfferGuard) readLease(ctx context.Context) (dbordereffect.CNPGSignedWriterGuardLease, error) {
	g.needsRenewal, g.renewFrom = false, ""
	state, err := g.call(ctx, cnpgGuardStateRequest{Action: "read"})
	if err != nil {
		return dbordereffect.CNPGSignedWriterGuardLease{}, err
	}
	if state.Signed == nil {
		g.needsRenewal = true
		return dbordereffect.CNPGSignedWriterGuardLease{}, dborderowner.ErrUnavailable
	}
	signed, err := currentCNPGKindSignedLease(state)
	if err != nil {
		return dbordereffect.CNPGSignedWriterGuardLease{}, dborderowner.ErrUnavailable
	}
	if time.Until(signed.Lease.ValidUntil) <= cnpgKindGuardRenewBefore {
		g.needsRenewal, g.renewFrom = true, state.ExchangeID
	}
	return signed, nil
}

func (g *cnpgKindOfferGuard) renew(ctx context.Context) {
	if g.running != nil {
		select {
		case g.retryAt = <-g.running:
			g.running = nil
		default:
			return
		}
	}
	if !g.needsRenewal || ctx.Err() != nil || time.Now().Before(g.retryAt) {
		return
	}
	g.needsRenewal = false
	done := make(chan time.Time, 1)
	g.running = done
	go func(from string) {
		g.exchange(ctx, from)
		done <- time.Now().Add(5 * time.Second)
	}(g.renewFrom)
}

func (g *cnpgKindOfferGuard) join() {
	if g.running != nil {
		g.retryAt = <-g.running
		g.running = nil
	}
}

func (g *cnpgKindOfferGuard) exchange(ctx context.Context, from string) {
	exchange, cancel := context.WithTimeout(ctx, g.budget)
	defer cancel()
	requested := false
	_, _ = readCNPGKindLease(exchange, func(ctx context.Context, q cnpgGuardStateRequest) (cnpgGuardStateResponse, error) {
		if q.Action == "read" && from != "" {
			q.Action, q.ExchangeID = "renewal", from
		}
		if q.Action != "request" {
			return g.call(ctx, q)
		}
		if requested {
			return cnpgGuardStateResponse{}, dborderowner.ErrUnavailable
		}
		requested = true
		state, err := g.call(ctx, q)
		if err != nil {
			cancel()
		}
		return state, err
	}, g.probe)
}

// A status reader can cancel while a single bounded evidence exchange stays
// active for the next caller. Every caller still checks the VWC and signed
// lease before returning a protected write deadline.
func boundedCNPGKindLeaseReader(budget time.Duration, call cnpgGuardStateCall, probe cnpgKindGuardProbe) dbordereffect.ReadCNPGWriterGuardLease {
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
				read, cancel := context.WithTimeout(context.Background(), budget)
				defer cancel()
				active.signed, active.err = readCNPGKindLease(read, call, probe)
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

func waitCNPGGuard(ctx context.Context, interval time.Duration) bool {
	timer := time.NewTimer(interval)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return ctx.Err() == nil
	}
}

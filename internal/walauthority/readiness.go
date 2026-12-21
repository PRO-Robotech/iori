// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"context"
	"net/http"
	"sync"
	"time"
)

const (
	readinessInterval = time.Second
	readinessMaxAge   = 2 * time.Second
	readinessMaxWait  = 1250 * time.Millisecond
)

// NewManagedOwner runs the readiness controller on the installed backend.
// Release stops and joins the controller before closing the backend.
func NewManagedOwner(ctx context.Context, config OwnerConfig, reader AdmissionReader, observer StreamObserver,
	closeBackend func() error,
) (http.Handler, func() error, error) {
	if ctx == nil || closeBackend == nil {
		return nil, nil, errInvalidConfig
	}
	owner, err := newOwnerWithBackend(config, reader, observer)
	if err != nil {
		return nil, nil, err
	}
	return owner, owner.startReadiness(ctx, closeBackend), nil
}

// The owner's mutex protects the publication together with the admission high-water marks.
type ownerReadiness struct {
	ctx         context.Context
	changed     chan struct{}
	publication readinessPublication
	invalidated uint64
}

type readinessPublication struct {
	grants     DatabaseGrants
	admission  Admission
	primary    wirePrimary
	flush      uint64
	observedAt time.Time
}

func (o *walVerification) startReadiness(ctx context.Context, closeBackend func() error) func() error {
	ctx, cancel := context.WithCancel(ctx)
	o.readiness = &ownerReadiness{ctx: ctx, changed: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		next := time.NewTimer(0)
		defer next.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-next.C:
				if ctx.Err() != nil {
					return
				}
				observation, stop := context.WithTimeout(ctx, o.timeout)
				o.reconcileReadiness(observation)
				stop()
				next.Reset(readinessInterval)
			}
		}
	}()
	return sync.OnceValue(func() error {
		cancel()
		<-done
		return closeBackend()
	})
}

func (o *walVerification) reconcileReadiness(ctx context.Context) {
	if !o.publishReadiness(ctx) {
		o.mu.Lock()
		o.invalidateReadinessLocked()
		o.mu.Unlock()
	}
}

func (o *walVerification) publishReadiness(ctx context.Context) bool {
	if o.kindBackend != nil && !o.kindBackend.prepare(ctx, o) {
		return false
	}
	admission, ok := o.readAdmission(ctx)
	if !ok {
		return false
	}
	o.mu.Lock()
	invalidated := o.readiness.invalidated
	o.mu.Unlock()
	sample, ok := o.observeReadinessStream(ctx, admission)
	if !ok {
		return false
	}
	current, ok := o.readAdmission(ctx)
	if !ok || current != admission {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if verificationExpired(ctx) || !o.usable || o.latest != admission || o.readiness.invalidated != invalidated ||
		!time.Now().Before(sample.ObservedAt.Add(readinessMaxAge)) {
		return false
	}
	o.readiness.publication = readinessPublication{
		grants:    sample.Grants,
		admission: admission, primary: wirePrimary(sample.Primary), flush: parseLSN(sample.FlushLSN), observedAt: sample.ObservedAt,
	}
	o.readiness.notifyLocked()
	return true
}

func (o *walVerification) invalidateReadinessLocked() {
	if o.readiness == nil {
		return
	}
	o.readiness.invalidated++
	if o.readiness.publication != (readinessPublication{}) {
		o.readiness.publication = readinessPublication{}
		o.readiness.notifyLocked()
	}
}

// Bind stream loss to the admission and serving address the operation checked.
func (o *walVerification) invalidateReadinessStream(a Admission, primary wirePrimary) {
	if o.readiness == nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if publication := o.readiness.publication; publication.primary == primary && publication.admission.sameGrant(a) {
		o.invalidateReadinessLocked()
	}
}

func (r *ownerReadiness) notifyLocked() {
	close(r.changed)
	r.changed = make(chan struct{})
}

// The background observer also samples grants on the primary. Only Kind
// may discover a different serving address through enrolled placement.
type readinessStreamObserver interface {
	observeReadinessStreams(context.Context, Admission) ([]StreamObservation, error)
}

func (o *walVerification) observeReadinessStream(ctx context.Context, a Admission) (StreamObservation, bool) {
	started := time.Now()
	var observations []StreamObservation
	var err error
	if observer, ok := o.observer.(readinessStreamObserver); ok {
		observations, err = observer.observeReadinessStreams(ctx, a)
		if o.profile == ProfileKindSingleNode && len(observations) == 1 && validKindAddressChange(a.Primary.ServerAddress, observations[0].Primary.ServerAddress) {
			a.Primary.ServerAddress = observations[0].Primary.ServerAddress
		}
	} else {
		observations, err = o.observer.ObserveStreams(ctx, a)
	}
	if err != nil || verificationExpired(ctx) || len(observations) != 1 || !observations[0].proves(a, started, time.Now()) {
		return StreamObservation{}, false
	}
	return observations[0], true
}

// A request consumes the controller's last completed reconciliation. A new
// stream sample alone cannot refresh a failed or expired catalog observation.
func (o *walVerification) contractPublication(admission Admission, packet wireRequest) (time.Time, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.readiness == nil || o.readiness.ctx.Err() != nil || !o.usable || o.latest != admission || !packet.wireContract.valid() {
		return time.Time{}, false
	}
	fact := o.readiness.publication
	if fact.admission != admission || fact.primary != packet.Primary {
		return time.Time{}, false
	}
	return fact.grantObservedAt(packet.wireContract, time.Now())
}

func (fact readinessPublication) grantObservedAt(scope wireContract, now time.Time) (time.Time, bool) {
	want := scope.walScope()
	for _, grant := range fact.grants {
		if grant.Contract == want.Contract && grant.DatabaseOID == want.DatabaseOID && grant.LoginOID == want.LoginOID &&
			!grant.ObservedAt.After(fact.observedAt) && now.Before(grant.ObservedAt.Add(readinessMaxAge)) {
			return grant.ObservedAt, true
		}
	}
	return time.Time{}, false
}

func (reply wireResponse) matchesContract(packet wireRequest, now time.Time) bool {
	if !contractPhase(packet.Phase) {
		return reply.wireContract == (wireContract{}) && reply.ContractObservedAt == ""
	}
	stamp, err := time.Parse(time.RFC3339Nano, reply.ContractObservedAt)
	return err == nil && utcInstant.MatchString(reply.ContractObservedAt) &&
		packet.wireContract.valid() && reply.wireContract == packet.wireContract &&
		!stamp.After(now.Add(clockSkew)) && now.Before(stamp.Add(readinessMaxAge))
}

func (reply wireReadinessResponse) validateObservation(now time.Time) (time.Time, error) {
	if reply.Status == primaryUnavailable && reply.ObservedAt == "" &&
		(reply.ContractObservedAt == nil || *reply.ContractObservedAt == "") {
		return time.Time{}, nil
	}
	observed, err := time.Parse(time.RFC3339Nano, reply.ObservedAt)
	if err != nil || !utcInstant.MatchString(reply.ObservedAt) || observed.After(now.Add(clockSkew)) ||
		!now.Before(observed.Add(readinessMaxAge+clockSkew)) ||
		(reply.Status != readinessReady && reply.Status != durabilityUnavailable) {
		return time.Time{}, errInvalidResponse
	}
	if reply.ContractObservedAt == nil {
		return time.Time{}, nil
	}
	grant, err := time.Parse(time.RFC3339Nano, *reply.ContractObservedAt)
	if err != nil || !utcInstant.MatchString(*reply.ContractObservedAt) || grant.After(observed) ||
		!now.Before(grant.Add(readinessMaxAge)) {
		return time.Time{}, errInvalidResponse
	}
	return grant, nil
}

func (o *walVerification) readReadiness(ctx context.Context, packet wireRequest) wireReadinessResponse {
	profile := o.profile
	if profile == "" {
		profile = ProfileProduction
	}
	reply := wireReadinessResponse{
		Version: packet.Version, RequestID: packet.RequestID, InstallationID: packet.InstallationID,
		Phase: packet.Phase, Profile: profile, Status: primaryUnavailable,
	}
	scoped := packet.Phase == contractReadinessPhase
	if scoped {
		reply.wireContract = packet.wireContract
		reply.ContractObservedAt = new(string)
		if !packet.wireContract.valid() || !apiDatabaseContract(packet.Contract) {
			return reply
		}
	}
	if o.readiness == nil {
		return reply
	}
	insert := parseLSN(packet.InsertLSN)
	wait := min(time.Duration(*packet.WaitMillis)*time.Millisecond, o.timeout/2)
	waitCtx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	var previous Admission
	for {
		o.mu.Lock()
		publication, changed := o.readiness.publication, o.readiness.changed
		current := o.usable && o.latest == publication.admission
		o.mu.Unlock()
		now := time.Now()
		if o.readiness.ctx.Err() != nil || publication.primary.identity() != packet.Primary.identity() ||
			!now.Before(publication.observedAt.Add(readinessMaxAge)) ||
			(previous.Generation != 0 && !publication.admission.sameGrant(previous)) {
			return reply
		}
		var grant time.Time
		if scoped {
			observedAt, ok := publication.grantObservedAt(packet.wireContract, now)
			if !current || !ok || publication.observedAt.After(now) || verificationExpired(ctx) {
				return reply
			}
			grant = observedAt
		}
		if publication.flush >= insert || waitCtx.Err() != nil {
			reply.ObservedAt = publication.observedAt.UTC().Format(time.RFC3339Nano)
			if scoped {
				*reply.ContractObservedAt = grant.UTC().Format(time.RFC3339Nano)
			}
			reply.Status = durabilityUnavailable
			if publication.flush >= insert {
				reply.Status = readinessReady
			}
			return reply
		}
		previous = publication.admission
		select {
		case <-changed:
		case <-waitCtx.Done():
		case <-o.readiness.ctx.Done():
		}
	}
}

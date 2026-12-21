// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"context"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/store"
)

// PeerIdentity identifies an exact credential registration in the owner's
// trust configuration. Each database peer has its own registration.
type PeerIdentity string

// StandbyAdmission identifies the designated physical stream and its peer.
type StandbyAdmission struct {
	ApplicationName string
	Channel         string
	PeerIdentity    PeerIdentity
	Remote          bool
}

// Admission is an installation's current quorum record. Revision is the
// nonzero, monotonically increasing modification revision of this record.
// Closing admission retains the last allocated generation. Reopening and
// changing a primary, peer, WAL line or designated stream require a higher
// generation published by the quorum after the required fencing and WAL checks.
type Admission struct {
	InstallationID        string
	Profile               Profile
	Revision              uint64
	Generation            uint64
	Active                bool
	Primary               store.Primary
	PrimaryPeerIdentity   PeerIdentity
	Standby               StandbyAdmission
	GenesisIntakeIdentity string
}

// AdmissionReader performs a fresh linearizable read of the installation's
// record on every call. It checks admission lease freshness if the quorum uses
// leases, returns a versioned inactive record for a known closure, and returns
// an error if it cannot establish the current state. It honors cancellation.
type AdmissionReader interface {
	CurrentAdmission(context.Context, string) (Admission, error)
}

// StreamObservation describes one independently identified physical WAL sender
// and the serving primary. ObservedAt is stamped with the observer's local
// clock when obtaining the live observations. SenderPID and SenderStartedAt
// bind successive samples to the same sender incarnation during catch-up.
// FlushLSN is the measured remote flush position, which may be absent during open.
type StreamObservation struct {
	ObservedAt          time.Time
	Generation          uint64
	Primary             store.Primary
	PrimaryPeerIdentity PeerIdentity
	StandbyPeerIdentity PeerIdentity
	ApplicationName     string
	Channel             string
	SystemIdentifier    string
	Timeline            string
	FlushLSN            string
	SenderPID           int32
	SenderStartedAt     time.Time
	// CLILoginDatabaseOID is zero when the readiness sample did not prove CLI login grants.
	CLILoginDatabaseOID uint32
	// CLILoginObservedAt predates the catalog statement and any subsequent
	// placement recheck. A later WAL sample cannot extend the grant.
	CLILoginObservedAt time.Time
}

// StreamObserver reads current evidence through an owner-controlled, read-only
// connection to the exact primary in the admission. It resolves the primary
// and standby identities from authenticated transport credentials and binds the
// standby credential, WAL lineage and flush position to the same live physical
// sender on the registered channel. An application_name is only a selection
// check. Missing evidence and ambiguous sender or channel matches must return
// an error or a non-singleton result. It honors cancellation.
type StreamObserver interface {
	ObserveStreams(context.Context, Admission) ([]StreamObservation, error)
}

func (a Admission) approval() wireApproval {
	return wireApproval{
		Generation: strconv.FormatUint(a.Generation, 10),
		Primary:    wirePrimary(a.Primary),
		Standby: wireStandby{
			ApplicationName: a.Standby.ApplicationName,
			Channel:         a.Standby.Channel,
			Remote:          a.Standby.Remote,
		},
	}
}

func (a Admission) validGrant() bool {
	return a.validGrantFor(ProfileProduction)
}

func (a Admission) validGrantFor(profile Profile) bool {
	return profile.Matches(a.Profile) && a.Active && wireID.MatchString(string(a.PrimaryPeerIdentity)) &&
		wireID.MatchString(string(a.Standby.PeerIdentity)) && a.PrimaryPeerIdentity != a.Standby.PeerIdentity &&
		a.approval().generation(profile) != 0
}

func (a Admission) sameGrant(b Admission) bool {
	a.Revision = b.Revision
	return a == b
}

func (s StreamObservation) proves(a Admission, started, finished time.Time) bool {
	return !s.ObservedAt.Before(started) && !s.ObservedAt.After(finished) &&
		s.Generation == a.Generation && s.Primary == a.Primary &&
		s.PrimaryPeerIdentity == a.PrimaryPeerIdentity && s.StandbyPeerIdentity == a.Standby.PeerIdentity &&
		s.ApplicationName == a.Standby.ApplicationName && s.Channel == a.Standby.Channel &&
		s.SystemIdentifier == a.Primary.SystemIdentifier && s.Timeline == a.Primary.Timeline
}

func (o *walVerification) readAdmission(ctx context.Context) (Admission, bool) {
	if verificationExpired(ctx) {
		return Admission{}, false
	}
	a, err := o.reader.CurrentAdmission(ctx, o.installationID)
	if err != nil || a.InstallationID != o.installationID || a.Revision == 0 {
		if !verificationExpired(ctx) {
			o.mu.Lock()
			o.invalidateReadinessLocked()
			o.mu.Unlock()
		}
		return Admission{}, false
	}
	return a, o.observeAdmission(ctx, a)
}

// The local high-water marks only veto older or conflicting quorum reads. A
// known closure or conflicting grant requires a newly published generation.
func (o *walVerification) observeAdmission(ctx context.Context, a Admission) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if verificationExpired(ctx) || a.Revision < o.latest.Revision {
		return false
	}
	if a.Revision == o.latest.Revision {
		o.usable = o.usable && a == o.latest
	} else {
		unchanged := o.usable && a.sameGrant(o.latest)
		newGeneration := a.Generation > o.generation
		o.latest, o.generation = a, max(o.generation, a.Generation)
		o.usable = (unchanged || newGeneration) && a.validGrantFor(o.profile)
	}
	if !o.usable || (o.readiness != nil && o.readiness.publication.admission.Generation != 0 &&
		!o.readiness.publication.admission.sameGrant(a)) {
		o.invalidateReadinessLocked()
	}
	return o.usable
}

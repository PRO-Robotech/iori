// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"context"
	"crypto/sha256"
	"net/netip"
	"time"
)

type sessionIndex uint8

const (
	sessionByID sessionIndex = iota
	sessionByOAuth
	sessionByRevision
)

type sessionLookup struct {
	index sessionIndex
	token string
}

func sessionLookupDigest(index sessionIndex, value string) []byte {
	input := append([]byte("iori-cli-session-lookup-v1\x00"), byte(index))
	digest := sha256.Sum256(append(input, value...))
	return digest[:]
}

type storedSession struct {
	entry   *session
	version int64
	now     time.Time
}

type sessionChange uint8

const (
	sessionUnchanged sessionChange = iota
	sessionWrite
	sessionDelete
)

// Session persistence commits short local mutations before returning their
// business result. A transition may commit a rejection, such as an invalid
// redeem attempt that consumes the last allowed proof. Callbacks use the
// storage clock and perform no network I/O. A nonzero expected version fences
// a follow-up mutation after an external credential check.
type sessionPersistence interface {
	create(context.Context, netip.Addr, func(time.Time) (*session, error)) (storedSession, error)
	read(context.Context, sessionLookup) (storedSession, error)
	change(context.Context, sessionLookup, int64, func(*session, time.Time) (sessionChange, error)) (int64, error)
	pruneExpired(context.Context) (int64, error)
}

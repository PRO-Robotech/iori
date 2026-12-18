// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

const (
	maxJournalBytes = 4 << 20
	journalVersion  = 3
)

var (
	errJournal       = errors.New("cannot access protected assignment controller state")
	reportKeyPattern = regexp.MustCompile("^iori-controller-[a-f0-9]{48}$")
)

// Journal is held for the entire controller lifetime under an exclusive
// process lock. All instances of that enrollment must use the same durable
// directory. The journal has no volatile fallback.
type Journal struct {
	directory          string
	lock               *os.File
	workloads          journalScopeLocks
	initialSlots       journalScopeLocks
	routed             sync.Mutex
	statusReports      journalScopeLocks
	identityProvision  journalScopeLocks
	workloadIdentities chan struct{}
}

func OpenJournal(directory string) (*Journal, error) {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		return nil, errJournal
	}
	lock, err := lockDirectory(directory)
	if err != nil {
		return nil, err
	}
	return &Journal{directory: directory, lock: lock, workloadIdentities: make(chan struct{}, 1)}, nil
}

func (j *Journal) Close() error {
	if j == nil || j.workloadIdentities == nil {
		return os.ErrInvalid
	}
	j.workloadIdentities <- struct{}{}
	defer j.unlockWorkloadIdentity()
	if j.lock == nil {
		return os.ErrClosed
	}
	err := j.lock.Close()
	j.lock = nil
	return err
}

func (j *Journal) syncDirectory() error {
	dir, err := trustedfile.OpenDirectory(j.directory)
	if err != nil {
		return errJournal
	}
	defer dir.Close()
	if dir.Sync() != nil {
		return errJournal
	}
	return nil
}

type journalEntry struct {
	Version       int       `json:"version"`
	Binding       string    `json:"binding"`
	Pair          pair      `json:"pair"`
	PolicyDigest  string    `json:"policyDigest"`
	NeedsReport   bool      `json:"needsReport"`
	ReportStarted bool      `json:"reportStarted"`
	Activated     bool      `json:"activated"`
	ClosedAt      time.Time `json:"closedAt"`
	ExpiresAt     time.Time `json:"expiresAt"`
	ReportBody    []byte    `json:"reportBody,omitempty"`
	ReportKey     string    `json:"reportKey,omitempty"`
	Sequences     []int64   `json:"sequences,omitempty"`
	Next          int       `json:"next"`
	Attempted     bool      `json:"attempted"`
	Done          bool      `json:"done"`
}

func (entry *journalEntry) valid(enrollment Enrollment) bool {
	count := len(enrollment.Owners)
	if entry.Version != journalVersion || entry.Binding != enrollment.Binding || !entry.Pair.valid() ||
		!digestPattern.MatchString(entry.PolicyDigest) || entry.Next < 0 || entry.Next > count ||
		(entry.Attempted && entry.Next == count) || (entry.Done && entry.Next != count) ||
		(entry.ReportStarted && !entry.NeedsReport) || (entry.Activated && !entry.ReportStarted) ||
		(entry.NeedsReport && (entry.Next != 0 || entry.Attempted) && !entry.Activated) {
		return false
	}
	if len(entry.ReportBody) == 0 {
		return entry.ReportKey == "" && entry.ClosedAt.IsZero() && entry.ExpiresAt.IsZero() &&
			len(entry.Sequences) == 0 && entry.Next == 0 && !entry.Attempted && !entry.ReportStarted && !entry.Activated && !entry.Done
	}
	if entry.ClosedAt.IsZero() || !entry.ExpiresAt.After(entry.ClosedAt) || len(entry.Sequences) != count ||
		(entry.NeedsReport && !reportKeyPattern.MatchString(entry.ReportKey)) || (!entry.NeedsReport && entry.ReportKey != "") {
		return false
	}
	for i, owner := range enrollment.Owners {
		sequence := entry.Sequences[i]
		if sequence < 0 || (owner.Target.Kind == "workloads") != (sequence > 0) {
			return false
		}
	}
	return true
}

func (j *Journal) entryPath(enrollment Enrollment) string {
	return filepath.Join(j.directory, enrollment.Address.EnvironmentID+".json")
}

func (j *Journal) load(enrollment Enrollment) (*journalEntry, error) {
	path := j.entryPath(enrollment)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, errJournal
	}
	raw, err := trustedfile.Read(path, maxJournalBytes, true)
	if err != nil {
		return nil, errJournal
	}
	var entry journalEntry
	if json.Unmarshal(raw, &entry) != nil || !entry.valid(enrollment) {
		return nil, errRecoveryRequired
	}
	encoded, err := json.Marshal(&entry)
	if err != nil || !bytes.Equal(raw, encoded) {
		return nil, errRecoveryRequired
	}
	return &entry, nil
}

func (j *Journal) save(enrollment Enrollment, entry *journalEntry) error {
	if !entry.valid(enrollment) {
		return errRecoveryRequired
	}
	raw, err := json.Marshal(entry)
	if err != nil || len(raw) > maxJournalBytes || trustedfile.WritePrivate(j.entryPath(enrollment), raw) != nil {
		return errJournal
	}
	return nil
}

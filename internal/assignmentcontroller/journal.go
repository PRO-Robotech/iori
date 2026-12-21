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
	volume             string
	storage            *os.File
	lock               *os.File
	workloads          journalScopeLocks
	initialSlots       journalScopeLocks
	routed             sync.Mutex
	statusReports      journalScopeLocks
	identityProvision  journalScopeLocks
	workloadIdentities chan struct{}
}

func OpenJournal(directory string) (*Journal, error) {
	return openJournal(directory, "")
}

// OpenJournalVolume prepares the same journal directory formerly mounted by
// subPath and keeps its descriptor for the controller lifetime.
func OpenJournalVolume(volume string) (*Journal, error) {
	if volume == "" {
		return nil, errJournal
	}
	return openJournal(filepath.Join(volume, "journal"), volume)
}

func openJournal(directory, volume string) (*Journal, error) {
	storage, err := openJournalDirectory(directory, volume, true)
	if err != nil {
		return nil, errJournal
	}
	lock, err := lockDirectory(storage)
	if err != nil {
		_ = storage.Close()
		return nil, err
	}
	return &Journal{directory: directory, volume: volume, storage: storage, lock: lock, workloadIdentities: make(chan struct{}, 1)}, nil
}

func openJournalDirectory(directory, volume string, prepare bool) (*os.File, error) {
	if volume != "" {
		if directory != filepath.Join(volume, "journal") {
			return nil, errJournal
		}
		return trustedfile.OpenJournalVolume(volume, prepare)
	}
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		return nil, errJournal
	}
	return trustedfile.OpenDirectory(directory)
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
	return errors.Join(j.lock.Close(), j.storage.Close())
}

// OpenPrivateDirectory opens the already enrolled directory for one operation
// by an installed controller component. The caller must close the returned
// descriptor. A replaced journal or lost process lock never authorizes access.
func (j *Journal) OpenPrivateDirectory(path string) (*os.File, error) {
	if j == nil || path != j.directory || trustedfile.CheckPrivateDirectory(j.storage) != nil {
		return nil, errJournal
	}
	dir, err := openJournalDirectory(path, j.volume, false)
	if err != nil {
		return nil, errJournal
	}
	current, currentErr := dir.Stat()
	held, heldErr := j.storage.Stat()
	if currentErr != nil || heldErr != nil || !os.SameFile(current, held) || !holdsDirectoryLock(j.storage, j.lock) {
		_ = dir.Close()
		return nil, errJournal
	}
	return dir, nil
}

func (j *Journal) confirmDirectory() error {
	dir, err := j.OpenPrivateDirectory(j.directory)
	if err != nil {
		return err
	}
	return dir.Close()
}

func (j *Journal) syncDirectory() error {
	if j.confirmDirectory() != nil || j.storage.Sync() != nil {
		return errJournal
	}
	return nil
}

func (j *Journal) read(path string, limit int) ([]byte, error) {
	if filepath.Dir(path) != j.directory || j.confirmDirectory() != nil {
		return nil, errJournal
	}
	return trustedfile.ReadPrivateAt(j.storage, filepath.Base(path), limit)
}

func (j *Journal) write(path string, raw []byte) error {
	if filepath.Dir(path) != j.directory || j.confirmDirectory() != nil {
		return errJournal
	}
	return trustedfile.WritePrivateAt(j.storage, filepath.Base(path), raw)
}

func (j *Journal) create(path string, raw []byte) error {
	if filepath.Dir(path) != j.directory || j.confirmDirectory() != nil {
		return errJournal
	}
	return trustedfile.CreatePrivateAt(j.storage, filepath.Base(path), raw)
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
	raw, err := j.read(j.entryPath(enrollment), maxJournalBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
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
	if err != nil || len(raw) > maxJournalBytes || j.write(j.entryPath(enrollment), raw) != nil {
		return errJournal
	}
	return nil
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"unicode/utf8"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

const (
	projectCreateJournalVersion = 1
	projectCreateJournalLimit   = 8 << 10
)

var (
	errProjectCreateJournalStorage  = errors.New("cannot access the protected Iori project creation intent")
	errProjectCreateJournalInvalid  = errors.New("invalid Iori project creation intent")
	errProjectCreateJournalBinding  = errors.New("Iori project creation intent belongs to another invocation")
	errProjectCreateJournalOutcome  = errors.New("invalid or conflicting Kaname project creation outcome")
	errProjectCreateJournalReadOnly = errors.New("Iori project creation intent is read-only")
)

type projectCreateJournalBinding struct {
	APIOrigin    string `json:"apiOrigin"`
	KanameIssuer string `json:"kanameIssuer"`
	UserID       string `json:"userId"`
	Profile      string `json:"profile"`
	AccountID    string `json:"accountId"`
	ProjectName  string `json:"projectName"`
}

func (binding projectCreateJournalBinding) valid() bool {
	api, apiErr := ioriclient.NormalizeOrigin(binding.APIOrigin)
	issuer, issuerErr := ioriclient.NormalizeOrigin(binding.KanameIssuer)
	return apiErr == nil && api == binding.APIOrigin && issuerErr == nil && issuer == binding.KanameIssuer &&
		ids.IsValid(binding.UserID, "usr") && profileName.MatchString(binding.Profile) &&
		ioriclient.ValidKanameProjectCreate(binding.AccountID, binding.ProjectName)
}

type projectCreateJournalRecord struct {
	Version         int                         `json:"version"`
	Binding         projectCreateJournalBinding `json:"binding"`
	DispatchStarted bool                        `json:"dispatchStarted"`
	OperationID     string                      `json:"operationId,omitempty"`
	ProjectID       string                      `json:"projectId,omitempty"`
	Rejection       int                         `json:"rejection,omitempty"`
	LocalStop       int                         `json:"localStop,omitempty"`
}

type projectCreateJournal struct {
	mu       sync.Mutex
	path     string
	writable bool
	record   projectCreateJournalRecord
}

// Only the caller that durably publishes the dispatch marker may send a POST
// and save its outcome. Opening a previous marker always yields a read-only view.
func openProjectCreateJournal(path string, binding projectCreateJournalBinding) (*projectCreateJournal, bool, error) {
	if path == "" {
		return nil, false, errProjectCreateJournalStorage
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, false, errProjectCreateJournalStorage
	}
	marker := projectCreateJournalRecord{Version: projectCreateJournalVersion, Binding: binding, DispatchStarted: true}
	raw, err := encodeProjectCreateJournal(marker)
	if err != nil {
		return nil, false, err
	}
	journal := &projectCreateJournal{path: path, record: marker}
	if err := trustedfile.CreatePrivate(path, raw); err == nil {
		journal.writable = true
		return journal, true, nil
	} else if !errors.Is(err, trustedfile.ErrExists) {
		return nil, false, errProjectCreateJournalStorage
	}
	existing, err := resumeProjectCreateJournal(path, binding)
	return existing, false, err
}

// An existing intent can only be reopened for reading. Its disappearance
// during a resume must never turn a read of an operation into a second POST.
func resumeProjectCreateJournal(path string, binding projectCreateJournalBinding) (*projectCreateJournal, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, errProjectCreateJournalStorage
	}
	record, err := readProjectCreateJournal(path)
	if err != nil {
		return nil, err
	}
	if record.Binding != binding {
		return nil, errProjectCreateJournalBinding
	}
	return &projectCreateJournal{path: path, record: record}, nil
}

func (journal *projectCreateJournal) SaveTicket(operationID, projectID string) error {
	if !ids.IsValid(operationID, "iop") || !ids.IsValid(projectID, "prj") {
		return errProjectCreateJournalOutcome
	}
	return journal.saveOutcome(operationID, projectID, 0, 0)
}

func (journal *projectCreateJournal) SaveRejection(exitCode int) error {
	if !validProjectCreateRejection(exitCode) {
		return errProjectCreateJournalOutcome
	}
	return journal.saveOutcome("", "", exitCode, 0)
}

func (journal *projectCreateJournal) SaveLocalStop(code int) error {
	if code != 9 && code != 130 {
		return errProjectCreateJournalOutcome
	}
	return journal.saveOutcome("", "", 0, code)
}

func (journal *projectCreateJournal) LocalStop() int {
	journal.mu.Lock()
	defer journal.mu.Unlock()
	return journal.record.LocalStop
}

func (journal *projectCreateJournal) saveOutcome(operationID, projectID string, rejection, localStop int) error {
	journal.mu.Lock()
	defer journal.mu.Unlock()
	if !journal.writable {
		return errProjectCreateJournalReadOnly
	}
	next := journal.record
	next.OperationID, next.ProjectID, next.Rejection, next.LocalStop = operationID, projectID, rejection, localStop
	if journal.record.OperationID != "" || journal.record.Rejection != 0 || journal.record.LocalStop != 0 {
		if next != journal.record {
			return errProjectCreateJournalOutcome
		}
		return nil
	}

	current, err := readProjectCreateJournal(journal.path)
	if err != nil {
		return err
	}
	// Directory synchronization may have failed after a successful rename. An
	// identical outcome can be written again to confirm its durability.
	if current != journal.record && current != next {
		return errProjectCreateJournalOutcome
	}
	raw, err := encodeProjectCreateJournal(next)
	if err != nil {
		return err
	}
	if err := trustedfile.WritePrivate(journal.path, raw); err != nil {
		return errProjectCreateJournalStorage
	}
	journal.record = next
	return nil
}

func (journal *projectCreateJournal) Ticket() (operationID, projectID string) {
	journal.mu.Lock()
	defer journal.mu.Unlock()
	return journal.record.OperationID, journal.record.ProjectID
}

func (journal *projectCreateJournal) Rejection() int {
	journal.mu.Lock()
	defer journal.mu.Unlock()
	return journal.record.Rejection
}

func (journal *projectCreateJournal) Close() error {
	journal.mu.Lock()
	defer journal.mu.Unlock()
	journal.writable = false
	return nil
}

func readProjectCreateJournal(path string) (projectCreateJournalRecord, error) {
	var record projectCreateJournalRecord
	raw, err := trustedfile.Read(path, projectCreateJournalLimit, true)
	if err != nil {
		return record, errProjectCreateJournalStorage
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode() != 0600 {
		return record, errProjectCreateJournalStorage
	}
	if !utf8.Valid(raw) || json.Unmarshal(raw, &record) != nil {
		return projectCreateJournalRecord{}, errProjectCreateJournalInvalid
	}
	canonical, err := encodeProjectCreateJournal(record)
	var compact bytes.Buffer
	// Round-trip comparison also rejects duplicate fields, aliases and omitted
	// mandatory fields, which encoding/json would otherwise accept.
	if err != nil || json.Compact(&compact, raw) != nil || !bytes.Equal(compact.Bytes(), canonical) {
		return projectCreateJournalRecord{}, errProjectCreateJournalInvalid
	}
	return record, nil
}

func encodeProjectCreateJournal(record projectCreateJournalRecord) ([]byte, error) {
	hasTicket := record.OperationID != "" || record.ProjectID != ""
	if record.Version != projectCreateJournalVersion || !record.DispatchStarted || !record.Binding.valid() ||
		(hasTicket && (!ids.IsValid(record.OperationID, "iop") || !ids.IsValid(record.ProjectID, "prj"))) ||
		(record.LocalStop != 0 && (hasTicket || record.Rejection != 0 || (record.LocalStop != 9 && record.LocalStop != 130))) ||
		(record.Rejection != 0 && (hasTicket || !validProjectCreateRejection(record.Rejection))) {
		return nil, errProjectCreateJournalInvalid
	}
	raw, err := json.Marshal(record)
	if err != nil || len(raw) > projectCreateJournalLimit {
		return nil, errProjectCreateJournalInvalid
	}
	return raw, nil
}

func validProjectCreateRejection(exitCode int) bool {
	switch exitCode {
	case 1, 2, 3, 4, 5, 6, 10:
		return true
	default:
		return false
	}
}

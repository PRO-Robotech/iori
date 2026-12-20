// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import "github.com/PRO-Robotech/iori/internal/trustedfile"

// JournalAccess reads the exact receipt and witness types shared with native
// admission. It does not expose the journal directory or raw file operations.
type JournalAccess struct {
	directory string
	journal   *Journal
}

func (j *Journal) Access() JournalAccess {
	return JournalAccess{directory: j.directory, journal: j}
}

// JournalAccessAt opens records in a legacy trusted directory without taking
// the controller's process lock.
func JournalAccessAt(directory string) JournalAccess {
	return JournalAccess{directory: directory}
}

func (a JournalAccess) read(path string, limit int) ([]byte, error) {
	if a.journal != nil {
		return a.journal.read(path, limit)
	}
	return trustedfile.Read(path, limit, true)
}

func (a JournalAccess) create(path string, raw []byte) error {
	if a.journal != nil {
		return a.journal.create(path, raw)
	}
	return trustedfile.CreatePrivate(path, raw)
}

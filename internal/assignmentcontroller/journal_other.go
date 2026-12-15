//go:build !unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import "os"

func lockDirectory(string) (*os.File, error) { return nil, errJournal }

func PrepareJournalVolume(string) error { return errJournal }

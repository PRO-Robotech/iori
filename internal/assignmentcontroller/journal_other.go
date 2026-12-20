//go:build !unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import "os"

func lockDirectory(*os.File) (*os.File, error) { return nil, errJournal }

func holdsDirectoryLock(*os.File, *os.File) bool { return false }

func PrepareJournalVolume(string) error { return errJournal }

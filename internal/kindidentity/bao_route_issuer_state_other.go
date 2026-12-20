//go:build !unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

func OpenManagedHTTPSIssuerJournal(string, string, bool) (*ManagedHTTPSIssuerJournal, error) {
	return nil, errRouteIssuerState
}

func lockManagedHTTPSIssuerState(*ManagedHTTPSIssuerJournal, string) (func(), error) {
	return nil, errRouteIssuerState
}

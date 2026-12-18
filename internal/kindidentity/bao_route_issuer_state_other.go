//go:build !unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

func checkManagedHTTPSIssuerDirectory(string) error { return errRouteIssuerState }

func lockManagedHTTPSIssuerState(string, string) (func(), error) { return nil, errRouteIssuerState }

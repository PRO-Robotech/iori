//go:build !linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

func (*ManagedHTTPSIssuerOwner) LockReconciler() (func(), error) { return nil, errRouteIssuerState }

func ManagedHTTPSIssuerReconcilerReady(*ManagedHTTPSIssuerJournal) error { return errRouteIssuerState }

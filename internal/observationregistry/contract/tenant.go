// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package contract defines the VictoriaLogs tenant identifier shared by the registry and the readers.
package contract

// Tenant holds the two positive VictoriaLogs tenant numbers. ProjectID denotes
// an Iori Application within the numbered Account.
type Tenant struct {
	AccountID uint32 `json:"account_number"`
	ProjectID uint32 `json:"project_number"`
}

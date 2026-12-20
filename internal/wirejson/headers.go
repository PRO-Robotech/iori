// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package wirejson

// VaultAuthorizationHeader carries the caller's dedicated OAuth bearer on the
// protected Vault API profile. The HTTP edge consumes it before dispatch.
const VaultAuthorizationHeader = "X-Iori-Vault-Authorization"

// RegistrationAuthorizationHeader carries the original Kaname human credential
// for native workload enrollment and its first-workload claim.
const RegistrationAuthorizationHeader = "X-Iori-Registration-Authorization"

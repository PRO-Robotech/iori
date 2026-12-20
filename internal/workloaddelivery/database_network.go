// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloaddelivery

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

// DatabaseNetworkLabel identifies all admitted replicas of one sealed
// database workload. Pod identity is used to establish admission, but neither
// the label nor the application ServiceAccount is different for a replica.
const DatabaseNetworkLabel = "iori.pro-robotech.io/database-network"

func (s Scope) DatabaseNetworkLabelValue() (string, error) {
	if !s.Valid() {
		return "", ErrConfig
	}
	// The workload can receive these credentials from a different Vault
	// namespace without acquiring a different Kubernetes identity.
	s.VaultNamespace = ""
	raw, err := json.Marshal(s)
	if err != nil {
		return "", ErrConfig
	}
	digest := sha256.Sum256(append([]byte("iori/database/network-source/v1\x00"), raw...))
	return hex.EncodeToString(digest[:24]), nil
}

func ValidDatabaseNetworkLabelValue(value string) bool {
	if len(value) != 48 {
		return false
	}
	for _, char := range value {
		if !('0' <= char && char <= '9') && !('a' <= char && char <= 'f') {
			return false
		}
	}
	return true
}

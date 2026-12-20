// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloaddelivery

import (
	"bytes"
	"encoding/json"
	"path"
	"reflect"
	"strings"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/gowebpki/jcs"
)

const MaxFileConfigBytes = 256 << 10

// FileConfig describes the immutable delivery.json projected by admission.
type FileConfig struct {
	Delivery            Config          `json:"delivery"`
	KanameCAFile        string          `json:"kanameCAFile,omitempty"`
	VaultCAFile         string          `json:"vaultCAFile,omitempty"`
	KanamePublicKeyFile string          `json:"kanamePublicKeyFile,omitempty"`
	PodUIDFile          string          `json:"podUIDFile"`
	AssertionFile       string          `json:"assertionFile"`
	Protected           *ProtectedOwner `json:"protected,omitempty"`
}

type ProtectedOwner struct {
	Origin                  string `json:"origin"`
	FederationTokenAudience string `json:"federationTokenAudience"`
}

func (config FileConfig) ApprovedPaths() bool {
	if config.PodUIDFile != InputMount+"/"+PodUIDFileName || config.AssertionFile != InputMount+"/"+TokenFileName {
		return false
	}
	if config.Protected != nil {
		return validProtectedOwnerOrigin(config.Delivery, config.Protected.Origin) && config.KanameCAFile == "" &&
			config.VaultCAFile == "" && config.KanamePublicKeyFile == "" &&
			config.Protected.FederationTokenAudience == config.Delivery.Issuer &&
			ValidFederatedAudiences(config.Delivery.SubjectTokenAudience, config.Protected.FederationTokenAudience, config.Delivery.VaultAudience)
	}
	return config.Delivery.JobMigration.IsZero() && config.KanameCAFile == InputMount+"/"+KanameCAFileName &&
		config.VaultCAFile == InputMount+"/"+VaultCAFileName &&
		config.KanamePublicKeyFile == InputMount+"/"+SigningKeyFileName
}

func validProtectedOwnerOrigin(config Config, origin string) bool {
	owner, ownerErr := ioriclient.NormalizeOrigin(origin)
	kaname, kanameErr := ioriclient.NormalizeOrigin(config.KanameOrigin)
	vault, vaultErr := ioriclient.NormalizeOrigin(config.VaultOrigin)
	return ownerErr == nil && kanameErr == nil && vaultErr == nil && owner == origin && owner != kaname && owner != vault
}

// DecodeFileConfig validates the exact shape shared by the plan owner and launcher.
func DecodeFileConfig(raw []byte) (FileConfig, error) {
	var config FileConfig
	if len(raw) > MaxFileConfigBytes {
		return config, ErrConfig
	}
	// Validate duplicate names and Unicode without using the JCS output to
	// decode Vault versions, since JCS represents numbers as float64.
	canonical, err := jcs.Transform(raw)
	clear(canonical)
	if err != nil || json.Unmarshal(raw, &config) != nil || config.Delivery.Bindings == nil {
		return FileConfig{}, ErrConfig
	}
	// An exact typed round trip rejects unknown, missing, null and case-folded
	// properties at all levels. Decode numbers without losing int64 precision.
	encoded, err := json.Marshal(config)
	if err != nil || !reflect.DeepEqual(deliveryConfigObject(raw), deliveryConfigObject(encoded)) {
		return FileConfig{}, ErrConfig
	}
	paths := []string{config.PodUIDFile, config.AssertionFile}
	if config.Protected == nil {
		paths = append(paths, config.KanameCAFile, config.VaultCAFile, config.KanamePublicKeyFile)
	}
	for _, path := range paths {
		if !ValidInputPath(path) {
			return FileConfig{}, ErrConfig
		}
	}
	return config, nil
}

func deliveryConfigObject(raw []byte) map[string]any {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var object map[string]any
	_ = decoder.Decode(&object) // The caller has validated the JSON syntax.
	return object
}

func ValidInputPath(name string) bool {
	return path.IsAbs(name) && name != "/" && path.Clean(name) == name && len(name) <= 4096 &&
		!strings.ContainsAny(name, "\x00\r\n")
}

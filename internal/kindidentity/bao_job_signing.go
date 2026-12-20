// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"

	"github.com/PRO-Robotech/iori/internal/platformsecrets"
)

const (
	nativeJobSigningEnv    = "IORI_NATIVE_JOBS"
	nativeJobSigningMap    = "openbao-native-job-public"
	nativeJobSigningPublic = "job-owner.ed25519"
	nativeJobSigningPath   = platformsecrets.Mount + "/data/prt-iori/native-jobs/job-owner-seed/v1"
)

func nativeJobSigningRole() FoundationRole {
	return FoundationRole{Name: "iori-job-owner-material", Namespace: "prt-iori", ServiceAccount: "iori-controller"}
}

// ConfiguredNativeJobs reads the OpenBao installation's opt-in Job profile.
func ConfiguredNativeJobs() (bool, error) {
	switch os.Getenv(nativeJobSigningEnv) {
	case "", "false":
		return false, nil
	case "true":
		return true, nil
	default:
		return false, errors.New("unsupported OpenBao native Job signing profile")
	}
}

func (b baoClient) initializeNativeJobSigning(ctx context.Context, token string) (map[string]string, error) {
	var generated [ed25519.SeedSize]byte
	if _, err := rand.Read(generated[:]); err != nil {
		return nil, err
	}
	defer clear(generated[:])
	saved, err := b.ensureBootstrapMaterial(ctx, token, nativeJobSigningPath, base64.StdEncoding.EncodeToString(generated[:]), databaseV2SecretValid)
	if err != nil {
		return nil, errors.New("OpenBao native Job signing material is unavailable")
	}
	seed, err := base64.StdEncoding.Strict().DecodeString(saved)
	defer clear(seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("invalid OpenBao native Job signing seed")
	}
	private := ed25519.NewKeyFromSeed(seed)
	defer clear(private)
	return map[string]string{nativeJobSigningPublic: base64.RawURLEncoding.EncodeToString(private[ed25519.SeedSize:])}, nil
}

func validNativeJobSigningPublication(cm publishedConfigMap) bool {
	value := cm.Data[nativeJobSigningPublic]
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return cm.Immutable && len(cm.Data) == 1 && err == nil && len(decoded) == ed25519.PublicKeySize &&
		[ed25519.PublicKeySize]byte(decoded) != [ed25519.PublicKeySize]byte{} && base64.RawURLEncoding.EncodeToString(decoded) == value
}

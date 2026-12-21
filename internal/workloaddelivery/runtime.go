// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloaddelivery

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"regexp"
)

var configMapName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)

// MaterialConfigMapName derives the only permitted native ConfigMap name
// from a full material digest. A malformed digest has no object name.
func MaterialConfigMapName(digest string) string {
	if !ValidMaterialDigest(digest) {
		return ""
	}
	hex := digest[len("sha256:"):]
	return "iori-delivery." + hex[:32] + "." + hex[32:]
}

func ValidConfigMapName(value string) bool {
	return len(value) <= 253 && configMapName.MatchString(value)
}

func ValidSubjectTokenAudience(value string) bool {
	return validTrustName(value)
}

func ValidFederatedAudiences(subject, federation, vault string) bool {
	return validTrustName(subject) && validTrustName(federation) && validTrustName(vault) &&
		subject != federation && subject != vault && federation != vault
}

const (
	ModeAnnotation               = "iori.pro-robotech.io/vault-delivery"
	ConfigMapAnnotation          = "iori.pro-robotech.io/delivery-config-map"
	MaterialDigestAnnotation     = "iori.pro-robotech.io/delivery-material-digest"
	SubjectAudienceAnnotation    = "iori.pro-robotech.io/delivery-token-audience"
	FederationAudienceAnnotation = "iori.pro-robotech.io/delivery-federation-token-audience"
	ModeKanameJWT                = "kaname-jwt"

	InputVolume             = "iori-delivery-input"
	InputMount              = "/run/iori/delivery"
	ConfigFileName          = "delivery.json"
	ConfigFile              = InputMount + "/" + ConfigFileName
	KanameCAFileName        = "kaname-ca.pem"
	VaultCAFileName         = "vault-ca.pem"
	OwnerCAFileName         = "delivery-owner-ca.pem"
	SigningKeyFileName      = "grant.pem"
	PodUIDFileName          = "pod.uid"
	PodNameFileName         = "pod.name"
	TokenFileName           = "token"
	FederationTokenFileName = "federation-token"
	OutputVolume            = "vault-secrets"
	OutputMount             = "/vault/secrets"
	OutputDirectory         = OutputMount + "/prepared"
)

// InstallPrepareArgs is the complete argv after /iori-launch in the single
// admitted init container. The sealed workload template only asks for --install.
func InstallPrepareArgs(digest string, durableJob bool) []string {
	args := []string{"--install", "--prepare-values", ConfigFile, digest}
	if durableJob {
		args = append(args, DurableJobPrepareArg)
	}
	return args
}

// MaterialDigest binds the exact config and trust bytes selected by the
// approved plan. Kubelet's per-Pod UID and token are outside this material.
func MaterialDigest(config, kanameCA, vaultCA, signingKey []byte) string {
	return digestMaterial("iori-workload-direct-material/v1\x00", config, kanameCA, vaultCA, signingKey)
}

func ProtectedMaterialDigest(config, ownerCA []byte) string {
	return digestMaterial("iori-workload-protected-material/v1\x00", config, ownerCA)
}

func digestMaterial(domain string, payloads ...[]byte) string {
	hash := sha256.New()
	hash.Write([]byte(domain))
	for _, payload := range payloads {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(payload)))
		hash.Write(size[:])
		hash.Write(payload)
	}
	return fmt.Sprintf("sha256:%x", hash.Sum(nil))
}

func ValidMaterialDigest(digest string) bool {
	return digestPattern.MatchString(digest)
}

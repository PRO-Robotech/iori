// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
)

const (
	publicPinMarker          = "@iori-public:"
	deliveryProfileMarker    = "@iori-profile:"
	installedPublicPinsMount = "/var/run/iori/public-pins"

	publicPinAPICaller            = "iori-api-to-proxy-client.spki.sha256"
	publicPinControllerCaller     = "iori-controller-to-proxy-client.spki.sha256"
	publicPinReconcilerCaller     = "iori-acl-controller-to-proxy-client.spki.sha256"
	publicPinProxyCaller          = "iori-proxy-internal-client.spki.sha256"
	publicPinAPIRouteProof        = "api-route-proof.ed25519"
	publicPinVaultProjectionProof = "vault-projection-proof-signing.ed25519"
	publicPinDeliveryProof        = "delivery-proof.ed25519"
	publicPinWorkloadOwner        = "workload-owner.ed25519"
	publicPinDatabaseProvider     = "iori-controller-database-provider-server.spki.sha256"
	publicPinJobOwner             = "job-owner.ed25519"

	kindDeliveryDomain        = "iori-kind-protected-delivery-v1"
	kindDeliveryInstallation  = "iori-mvp"
	kindDeliveryCluster       = "iori-kind"
	kindDeliveryProfile       = "protected"
	kindDeliveryAudience      = "urn:iori:workload"
	kindDeliveryCarrierPrefix = "zot.prt-zot.svc.cluster.local:5000/iori/system/iori-launch-init@"
)

var installedPublicPinNames = [...]string{
	publicPinAPICaller, publicPinControllerCaller, publicPinReconcilerCaller, publicPinProxyCaller,
	publicPinAPIRouteProof, publicPinVaultProjectionProof, publicPinDeliveryProof, publicPinWorkloadOwner,
}

var errInstalledPublicPins = errors.New("invalid installed Iori public pins or profile configuration")

type publicPinBinding struct {
	name  string
	apply func(string)
}

type deliveryProfileBinding struct {
	field     *string
	arguments []string
}

// publicPinReferences records the fields authorized by a typed configuration
// loader. A marker found anywhere else is an invalid configuration.
type publicPinReferences struct {
	installation string
	pins         []publicPinBinding
	profiles     []deliveryProfileBinding
	invalid      bool
}

func (r *publicPinReferences) pin(field *string, name string) {
	if *field == publicPinMarker+name {
		r.pins = append(r.pins, publicPinBinding{name, func(value string) { *field = value }})
	}
}

func (r *publicPinReferences) vaultRoleKey(key *VaultRoleKey, name, issuer string) {
	if key.Issuer == issuer && key.KeyID == "installation-v1" {
		r.pin(&key.PublicKey, name)
	}
}

func (r *publicPinReferences) workloadProof(proof *AssignmentProof) {
	if proof.Audience != "iori-assignment" {
		return
	}
	expected := FenceScope{Kind: "workloads", TargetID: "initial-workload", Mechanism: "fenced_at_owner"}
	for index := range proof.Keys {
		key := &proof.Keys[index]
		if key.Issuer == "iori-workload-owner" && key.KeyID == "v1" && len(key.Scopes) == 1 && key.Scopes[0] == expected {
			r.pin(&key.PublicKey, publicPinWorkloadOwner)
		}
	}
}

func (r *publicPinReferences) nativeJobProof(proof *AssignmentProof) {
	if proof.Audience != "iori-assignment" {
		return
	}
	expected := FenceScope{Kind: "jobs", TargetID: "native-jobs", Mechanism: "fenced_at_owner"}
	for index := range proof.Keys {
		key := &proof.Keys[index]
		if key.Issuer == "iori-job-owner" && key.KeyID == "v1" && len(key.Scopes) == 1 && key.Scopes[0] == expected {
			r.pin(&key.PublicKey, publicPinJobOwner)
		}
	}
}

type deliveryProfileInputs struct {
	carrierImage       string
	vaultProfileDigest string
	ownerCADigest      string
}

func (r *publicPinReferences) deliveryProfile(field *string, expected deliveryProfileInputs) {
	encoded, marker := strings.CutPrefix(*field, deliveryProfileMarker)
	if !marker {
		return
	}
	arguments, ok := deliveryProfileArguments(encoded, r.installation, expected)
	if !ok {
		r.invalid = true
		return
	}
	r.profiles = append(r.profiles, deliveryProfileBinding{field, arguments})
}

func deliveryProfileArguments(encoded, installation string, expected deliveryProfileInputs) ([]string, bool) {
	if len(encoded) == 0 || len(encoded) > 1024 {
		return nil, false
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || base64.StdEncoding.EncodeToString(raw) != encoded {
		return nil, false
	}
	var bounds []string
	if json.Unmarshal(raw, &bounds) != nil || len(bounds) != 8 ||
		bounds[0] != kindDeliveryDomain || bounds[1] != installation || installation != kindDeliveryInstallation ||
		bounds[2] != kindDeliveryCluster || bounds[3] != kindDeliveryProfile || bounds[4] != kindDeliveryAudience {
		return nil, false
	}
	imageDigest, validImage := strings.CutPrefix(bounds[5], kindDeliveryCarrierPrefix)
	if !validImage || !validPublicProfileDigest(imageDigest) || !validPublicProfileDigest(bounds[6]) ||
		!validPublicProfileDigest(bounds[7]) ||
		(expected.carrierImage != "" && bounds[5] != expected.carrierImage) ||
		(expected.vaultProfileDigest != "" && bounds[6] != expected.vaultProfileDigest) ||
		(expected.ownerCADigest != "" && bounds[7] != expected.ownerCADigest) {
		return nil, false
	}
	canonical, err := json.Marshal(bounds)
	return bounds, err == nil && bytes.Equal(canonical, raw)
}

func validPublicProfileDigest(value string) bool {
	raw, hasPrefix := strings.CutPrefix(value, "sha256:")
	_, valid := canonicalPublicPin(raw, false)
	return hasPrefix && valid
}

func canonicalPublicPin(value string, signingKey bool) ([sha256.Size]byte, bool) {
	var decoded []byte
	var err error
	if signingKey {
		if len(value) != 43 {
			return [sha256.Size]byte{}, false
		}
		decoded, err = base64.RawURLEncoding.Strict().DecodeString(value)
		if err == nil && base64.RawURLEncoding.EncodeToString(decoded) != value {
			return [sha256.Size]byte{}, false
		}
	} else {
		if len(value) != sha256.Size*2 {
			return [sha256.Size]byte{}, false
		}
		decoded, err = hex.DecodeString(value)
		if err == nil && hex.EncodeToString(decoded) != value {
			return [sha256.Size]byte{}, false
		}
	}
	if err != nil || len(decoded) != sha256.Size {
		return [sha256.Size]byte{}, false
	}
	key := [sha256.Size]byte(decoded)
	return key, key != [sha256.Size]byte{}
}

// countPublicReferences inspects decoded tokens so escaping '@' or the role
// cannot conceal a reference, and a property name cannot act as a reference.
func countPublicReferences(raw []byte) (int, error) {
	if !bytes.Contains(raw, []byte("@iori-")) && !bytes.Contains(raw, []byte(`\u`)) {
		return 0, nil
	}
	count := 0
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return count, nil
		}
		if err != nil {
			return 0, errInstalledPublicPins
		}
		if value, ok := token.(string); ok &&
			(strings.Contains(value, publicPinMarker) || strings.Contains(value, deliveryProfileMarker)) {
			count++
		}
	}
}

func (r publicPinReferences) resolve(raw []byte) error {
	return r.resolveWithLoader(raw, func() (map[string]string, error) {
		return loadInstalledPublicPinValues(r.pinNames())
	})
}

func (r publicPinReferences) pinNames() []string {
	names := installedPublicPinNames[:]
	for _, name := range [...]string{publicPinDatabaseProvider, publicPinJobOwner} {
		if slices.ContainsFunc(r.pins, func(binding publicPinBinding) bool { return binding.name == name }) {
			names = append(names, name)
		}
	}
	return names
}

func (r publicPinReferences) resolveWithLoader(raw []byte, load func() (map[string]string, error)) error {
	return r.resolveWithPins(raw, r.pinNames(), load)
}

func (r publicPinReferences) resolveWithPins(raw []byte, names []string, load func() (map[string]string, error)) error {
	count, err := countPublicReferences(raw)
	if err != nil || r.invalid || count != len(r.pins)+len(r.profiles) {
		return errInstalledPublicPins
	}
	if count == 0 {
		return nil
	}
	if r.installation != kindDeliveryInstallation {
		return errInstalledPublicPins
	}
	values, err := load()
	if err != nil || !validInstalledPublicPins(values, names) {
		return errInstalledPublicPins
	}
	for _, profile := range r.profiles {
		encoded, err := json.Marshal(append(profile.arguments, values[publicPinDeliveryProof]))
		if err != nil {
			return errInstalledPublicPins
		}
		digest := sha256.Sum256(encoded)
		*profile.field = "sha256:" + hex.EncodeToString(digest[:])
	}
	for _, binding := range r.pins {
		binding.apply(values[binding.name])
	}
	return nil
}

func validInstalledPublicPins(values map[string]string, names []string) bool {
	if len(values) != len(names) {
		return false
	}
	seen := make(map[[sha256.Size]byte]bool, len(values))
	for _, name := range names {
		value, valid := canonicalPublicPin(values[name], strings.HasSuffix(name, ".ed25519"))
		if !valid || seen[value] {
			return false
		}
		seen[value] = true
	}
	return true
}

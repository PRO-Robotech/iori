// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
)

func TestKindQualificationCapturePublicReferences(t *testing.T) {
	vaultDigest := sha256.Sum256([]byte("installed Vault profile"))
	enrollment := databaseQualificationCaptureEnrollment{
		Target:             AssignmentDatabaseQualificationEndpoint{PeerSPKISHA256: publicPinMarker + kindQualificationTargetServerPin},
		Caller:             qualificationPeerFile{SPKISHA256: publicPinMarker + kindQualificationIssuerCallerPin},
		WALPeerSPKISHA256:  publicPinMarker + kindQualificationWALServerPin,
		VaultProfileDigest: "sha256:" + hex.EncodeToString(vaultDigest[:]),
	}
	encode := func(p databaseQualificationCaptureEnrollment) []byte {
		t.Helper()
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	pins := syntheticKindQualificationCapturePins()
	load := func() (map[string]string, error) { return pins, nil }
	resolved, err := enrollment.resolveKindPublicReferencesWithLoader(encode(enrollment), kindDeliveryInstallation, load)
	if err != nil {
		t.Fatal(err)
	}
	if resolved.Target.PeerSPKISHA256 != pins[kindQualificationTargetServerPin] ||
		resolved.WALPeerSPKISHA256 != pins[kindQualificationWALServerPin] || resolved.Caller.SPKISHA256 != pins[kindQualificationIssuerCallerPin] ||
		resolved.VaultProfileDigest != enrollment.VaultProfileDigest {
		t.Fatal("the capture enrollment did not bind its three peers and preserve the installed Vault profile")
	}
	wrong := enrollment
	wrong.Target.PeerSPKISHA256 = publicPinMarker + kindQualificationWALServerPin
	if _, err := wrong.resolveKindPublicReferencesWithLoader(encode(wrong), kindDeliveryInstallation, load); !errors.Is(err, errInstalledPublicPins) {
		t.Fatalf("the target accepted a reference to the WAL server pin: %v", err)
	}
	wrong = enrollment
	wrong.Caller.URI = publicPinMarker + kindQualificationReadCallerPin
	if _, err := wrong.resolveKindPublicReferencesWithLoader(encode(wrong), kindDeliveryInstallation, load); !errors.Is(err, errInstalledPublicPins) {
		t.Fatalf("the caller URI accepted an unrelated public pin reference: %v", err)
	}
	wrong = enrollment
	wrong.VaultProfileDigest, _ = fixtureDeliveryProfile(t)
	if _, err := wrong.resolveKindPublicReferencesWithLoader(encode(wrong), kindDeliveryInstallation, load); !errors.Is(err, errInstalledPublicPins) {
		t.Fatalf("the capture accepted a workload delivery profile marker as its Vault profile: %v", err)
	}
	pins[kindQualificationWALServerPin] = pins[kindQualificationTargetServerPin]
	if _, err := enrollment.resolveKindPublicReferencesWithLoader(encode(enrollment), kindDeliveryInstallation, load); !errors.Is(err, errInstalledPublicPins) {
		t.Fatalf("the capture accepted the same key for WAL and the API target: %v", err)
	}
	delete(pins, kindQualificationWALServerPin)
	if _, err := enrollment.resolveKindPublicReferencesWithLoader(encode(enrollment), kindDeliveryInstallation, load); !errors.Is(err, errInstalledPublicPins) {
		t.Fatalf("the capture resolved an installation with a missing WAL server pin: %v", err)
	}
}

func syntheticKindQualificationCapturePins() map[string]string {
	pins := make(map[string]string, len(kindQualificationCapturePublicPins))
	for _, key := range kindQualificationCapturePublicPins {
		value := sha256.Sum256([]byte(key))
		pins[key] = hex.EncodeToString(value[:])
	}
	return pins
}

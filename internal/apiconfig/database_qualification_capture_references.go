// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

const (
	kindQualificationCapturePublicMount = "/var/run/iori/cnpg-native-audit/qualification-pins"
	kindQualificationReadCallerPin      = "reader.spki.sha256"
	kindQualificationIssuerCallerPin    = "verifier.spki.sha256"
	kindQualificationTargetServerPin    = "target-server.spki.sha256"
	kindQualificationWALServerPin       = "wal-server.spki.sha256"
)

var kindQualificationCapturePublicPins = [...]string{
	kindQualificationReadCallerPin, kindQualificationIssuerCallerPin, kindQualificationTargetServerPin,
	kindQualificationWALServerPin,
}

// resolveKindPublicReferences pairs the deferred Kind profile with public
// material from the enrolled certificate verifier. Static authority profiles
// continue to use their literal pins.
func (p databaseQualificationCaptureEnrollment) resolveKindPublicReferences(raw []byte, installationID string) (databaseQualificationCaptureEnrollment, error) {
	return p.resolveKindPublicReferencesWithLoader(raw, installationID, func() (map[string]string, error) {
		return loadProjectedPublicPinValues(kindQualificationCapturePublicMount, kindQualificationCapturePublicPins[:])
	})
}

func (p databaseQualificationCaptureEnrollment) resolveKindPublicReferencesWithLoader(raw []byte, installationID string,
	load func() (map[string]string, error),
) (databaseQualificationCaptureEnrollment, error) {
	references := publicPinReferences{installation: installationID}
	references.pin(&p.Target.PeerSPKISHA256, kindQualificationTargetServerPin)
	references.pin(&p.WALPeerSPKISHA256, kindQualificationWALServerPin)
	references.pin(&p.Caller.SPKISHA256, kindQualificationIssuerCallerPin)
	if len(references.pins) != 3 || !validPublicProfileDigest(p.VaultProfileDigest) {
		return databaseQualificationCaptureEnrollment{}, errInstalledPublicPins
	}
	if err := references.resolveWithPins(raw, kindQualificationCapturePublicPins[:], load); err != nil {
		return databaseQualificationCaptureEnrollment{}, err
	}
	return p, nil
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package registrationrecovery

import (
	"crypto/sha256"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"unicode"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

var profilePattern = regexp.MustCompile(`^v1-[0-9a-f]{64}$`)
var workloadTrustPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// ValidProfile identifies the versioned digest of an installed CLI profile.
func ValidProfile(digest string) bool { return profilePattern.MatchString(digest) }

// Profile is the metadata bound at reservation time. None of its origins
// are destinations for server requests.
type Profile struct {
	APIOrigin, PrimaryPortalOrigin, PrimaryAudience, PrimaryClientID     string
	RegistrationAudience, RegistrationPortalOrigin, RegistrationClientID string
	ClusterID, WorkloadTrustDigest                                       string
}

// Digest preserves the v1 reservation fingerprint across the CLI and service.
func (p Profile) Digest() string {
	fields := []string{
		"iori-registration-recovery/v1", p.APIOrigin, p.PrimaryPortalOrigin, p.PrimaryAudience, p.PrimaryClientID,
		p.RegistrationAudience, p.RegistrationPortalOrigin, p.RegistrationClientID, p.ClusterID, p.WorkloadTrustDigest,
	}
	return fmt.Sprintf("v1-%x", sha256.Sum256([]byte(strings.Join(fields, "\x00")+"\x00")))
}

// ValidWorkloadClaim checks the supplied metadata before reproducing the
// fingerprint. Client IDs and audiences come from verified credentials.
func (p Profile) ValidWorkloadClaim() bool {
	if !jwsv1.ValidID(p.PrimaryClientID) || !jwsv1.ValidID(p.RegistrationClientID) ||
		p.PrimaryClientID == p.RegistrationClientID || !jwsv1.ValidID(p.ClusterID) ||
		!workloadTrustPattern.MatchString(p.WorkloadTrustDigest) || p.PrimaryAudience == "" ||
		len(p.PrimaryAudience) > 512 || strings.IndexFunc(p.PrimaryAudience, unsafeCharacter) >= 0 ||
		p.PrimaryAudience == p.RegistrationAudience {
		return false
	}
	for _, origin := range []string{p.APIOrigin, p.PrimaryPortalOrigin, p.RegistrationAudience, p.RegistrationPortalOrigin} {
		if !validHTTPSOrigin(origin) {
			return false
		}
	}
	return true
}

func validHTTPSOrigin(origin string) bool {
	if len(origin) > 512 || strings.ContainsAny(origin, "\\?#") || strings.IndexFunc(origin, unsafeCharacter) >= 0 {
		return false
	}
	u, err := url.Parse(origin)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.Opaque == "" && u.User == nil && u.Path == ""
}

func unsafeCharacter(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }

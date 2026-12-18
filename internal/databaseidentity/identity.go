// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package databaseidentity defines the public identity of a PostgreSQL order.
// Credentials and physical provider coordinates never participate in it.
package databaseidentity

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/registrationversion"
)

var (
	requestID = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	sourceID  = regexp.MustCompile(`^db-[0-9a-f]{64}$`)
)

func ValidSourceID(id string) bool  { return sourceID.MatchString(id) }
func ValidRequestID(id string) bool { return requestID.MatchString(id) }

// SourceID preserves the registry's v1 domain separation and field order.
// Empty or ambiguous coordinates must never name a Kaname or OpenBao object.
func SourceID(installation, account, project, application, environment, request string) string {
	if !jwsv1.ValidID(installation) || !jwsv1.ValidID(account) || !jwsv1.ValidID(project) ||
		!jwsv1.ValidApplicationID(application) || !jwsv1.ValidEnvironmentID(environment) || !ValidRequestID(request) {
		return ""
	}
	coordinates := strings.Join([]string{"iori/database-order-source/v1", installation, account, project, application, environment, request}, "\x00")
	sum := sha256.Sum256([]byte(coordinates))
	return "db-" + hex.EncodeToString(sum[:])
}

// RegisteredVersion identifies the initial publication AND the immutable
// native Kaname registration that the owner must confirm before resolving it.
func RegisteredVersion(stamp time.Time) string {
	if !registrationversion.Valid(stamp) || stamp.UnixMicro() <= 0 {
		return ""
	}
	return "initial-" + strconv.FormatInt(stamp.UnixMicro(), 10)
}

func RegistrationTime(version string) (time.Time, bool) {
	raw, ok := strings.CutPrefix(version, "initial-")
	if !ok {
		return time.Time{}, false
	}
	micros, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || micros <= 0 {
		return time.Time{}, false
	}
	stamp := time.UnixMicro(micros).UTC()
	if RegisteredVersion(stamp) != version {
		return time.Time{}, false
	}
	return stamp, true
}

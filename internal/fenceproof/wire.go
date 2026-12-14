// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package fenceproof

import (
	"regexp"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

var (
	digestPattern      = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	observationPattern = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:[.]\d{1,3})?Z$`)
)

type target struct {
	Kind     string `json:"kind"`
	TargetID string `json:"targetId"`
}

type payload struct {
	Version       int     `json:"sv"`
	Issuer        string  `json:"iss"`
	Audience      string  `json:"aud"`
	JTI           string  `json:"jti"`
	IssuedAt      int64   `json:"iat"`
	ExpiresAt     int64   `json:"exp"`
	Address       Address `json:"address"`
	Generation    string  `json:"assignmentGeneration"`
	Revision      string  `json:"desiredRevision"`
	TargetsDigest string  `json:"protectedTargetsDigest"`
	Target        target  `json:"target"`
	Mechanism     string  `json:"mechanism"`
	EvidenceRef   string  `json:"evidenceRef"`
	ObservedAt    string  `json:"observedAt"`
}

func (a Address) valid() bool {
	return jwsv1.ValidID(a.AccountID) && jwsv1.ValidID(a.ProjectID) &&
		jwsv1.ValidApplicationID(a.ApplicationID) && jwsv1.ValidEnvironmentID(a.EnvironmentID)
}

func (t target) valid() bool {
	switch t.Kind {
	case "workloads", "routes", "jobs":
		return jwsv1.ValidID(t.TargetID)
	default:
		return false
	}
}

func validMechanism(mechanism string) bool {
	return mechanism == "fenced_at_owner" || mechanism == "previous_writer_stopped"
}

func (p payload) matches(a Attempt) bool {
	return p.Address == a.Address && p.Address.valid() &&
		a.Generation > 0 && p.Generation == strconv.FormatInt(a.Generation, 10) &&
		a.Revision >= 0 && p.Revision == strconv.FormatInt(a.Revision, 10) &&
		p.TargetsDigest == a.TargetsDigest && digestPattern.MatchString(p.TargetsDigest) &&
		p.Target.Kind == a.Kind && p.Target.TargetID == a.TargetID && p.Mechanism == a.Mechanism &&
		p.EvidenceRef == a.EvidenceRef && jwsv1.ValidID(p.EvidenceRef)
}

func (p payload) validTime(now time.Time, a Attempt) bool {
	if p.IssuedAt < 0 || p.IssuedAt > jwsv1.MaxSafeEpoch ||
		p.ExpiresAt <= p.IssuedAt || p.ExpiresAt > jwsv1.MaxSafeEpoch || p.ExpiresAt-p.IssuedAt > 300 {
		return false
	}
	issued, expires := time.Unix(p.IssuedAt, 0), time.Unix(p.ExpiresAt, 0)
	if issued.After(now.Add(5*time.Second)) || !now.Before(expires) || !observationPattern.MatchString(p.ObservedAt) {
		return false
	}
	observed, err := time.Parse(time.RFC3339Nano, p.ObservedAt)
	return err == nil && observed.Equal(a.ObservedAt) && !observed.After(issued.Add(5*time.Second)) &&
		(a.RequestedAt.IsZero() || !observed.Before(a.RequestedAt))
}

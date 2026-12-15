// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package walgenesis verifies the evidence for the first WAL admission. It
// does not publish admissions or grant authority to initialize a database.
package walgenesis

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/walauthority"
)

const (
	initialTimeline = "00000001"
	maxAttestation  = 16 << 10
)

var (
	ErrUnproven  = errors.New("initial WAL admission is unproven")
	physicalSlot = regexp.MustCompile(`^[a-z0-9_]{1,63}$`)
)

// Record identifies the exact closed admission and opaque revision enrolled
// before creating the database.
type Record struct {
	Namespace       string `json:"namespace"`
	Name            string `json:"name"`
	InstallationID  string `json:"installationId"`
	UID             string `json:"uid"`
	ResourceVersion string `json:"resourceVersion"`
}

// Marker is stamped by the trusted initial initdb phase, before installing
// application writers. Its nonce is unique to this admission UID.
type Marker struct {
	AdmissionUID     string `json:"admissionUid"`
	InstallationID   string `json:"installationId"`
	Nonce            string `json:"nonce"`
	SystemIdentifier string `json:"systemIdentifier"`
	DatabaseOID      uint32 `json:"databaseOid"`
	Timeline         string `json:"timeline"`
}

type InstanceStorage struct {
	ClaimUID  string `json:"claimUid"`
	VolumeUID string `json:"volumeUid"`
	NodeUID   string `json:"nodeUid"`
}

// Placement reports independently attested physical failure domains for the
// pinned nodes. Distinct Kubernetes names or labels cannot establish these.
type Placement struct {
	PrimaryFailureDomain string `json:"primaryFailureDomain"`
	StandbyFailureDomain string `json:"standbyFailureDomain"`
}

// IntakeReceipts refer to the independent witness's evidence. The witness
// checks storage provisioning, the actual CNPG initdb execution and the
// continuous writer fence from prior to provisioning through attestation.
type IntakeReceipts struct {
	FreshStorageSHA256 string `json:"freshStorageSha256"`
	InitDBSHA256       string `json:"initdbSha256"`
	WriterFenceSHA256  string `json:"writerFenceSha256"`
}

type ReplicationClient struct {
	Role      string `json:"role"`
	SubjectDN string `json:"subjectDn"`
	IssuerDN  string `json:"issuerDn"`
	Serial    string `json:"serial"`
}

// Attestation is signed by an authorized genesis witness after inspecting the
// installation from before provisioning. A signed payload uses json.Marshal
// on this type with the profile's SigningDomain prepended.
type Attestation struct {
	Version           int                       `json:"version"`
	Profile           Profile                   `json:"profile"`
	Record            Record                    `json:"record"`
	Topology          walauthority.CNPGTopology `json:"topology"`
	Marker            Marker                    `json:"marker"`
	PrimaryStorage    InstanceStorage           `json:"primaryStorage"`
	StandbyStorage    InstanceStorage           `json:"standbyStorage"`
	Placement         Placement                 `json:"placement"`
	IntakeReceipts    IntakeReceipts            `json:"intakeReceipts"`
	ServerCertificate string                    `json:"serverCertificateSha256"`
	ReplicationClient ReplicationClient         `json:"replicationClient"`
	Slot              string                    `json:"slot"`
	MinimumFlushLSN   string                    `json:"minimumFlushLsn"`
	IssuedAt          time.Time                 `json:"issuedAt"`
	ExpiresAt         time.Time                 `json:"expiresAt"`
}

func verifyAttestation(payload, signature []byte, trust profileTrust, now time.Time) (Attestation, error) {
	domain := trust.profile.SigningDomain()
	if domain == "" || len(payload) == 0 || len(payload) > maxAttestation || len(signature) != ed25519.SignatureSize ||
		len(trust.key) != ed25519.PublicKeySize || !ed25519.Verify(trust.key, append([]byte(domain), payload...), signature) {
		return Attestation{}, ErrUnproven
	}
	var claim Attestation
	if json.Unmarshal(payload, &claim) != nil {
		return Attestation{}, ErrUnproven
	}
	// Marshal equality rejects duplicate properties and unknown fields, as
	// well as differently encoded values in the trusted signed envelope.
	canonical, err := json.Marshal(claim)
	if err != nil || !bytes.Equal(payload, canonical) || !trust.matches(claim) || !claim.validAt(now) {
		return Attestation{}, ErrUnproven
	}
	return claim, nil
}

func (a Attestation) validAt(now time.Time) bool {
	return a.Version == 1 && a.Record.valid() && a.Topology.Valid() && a.Topology.Namespace == a.Record.Namespace &&
		a.Marker.valid(a.Record) && a.PrimaryStorage.valid() && a.StandbyStorage.valid() &&
		a.PrimaryStorage.ClaimUID != a.StandbyStorage.ClaimUID && a.PrimaryStorage.VolumeUID != a.StandbyStorage.VolumeUID &&
		a.validPlacement() && a.IntakeReceipts.valid() &&
		hexProof(a.ServerCertificate) && a.ReplicationClient.Role == "streaming_replica" &&
		a.ReplicationClient.SubjectDN != "" && a.ReplicationClient.IssuerDN != "" && a.ReplicationClient.Serial != "" &&
		physicalSlot.MatchString(a.Slot) && walPosition(a.MinimumFlushLSN) != 0 &&
		!a.IssuedAt.IsZero() && !now.Before(a.IssuedAt) && now.Before(a.ExpiresAt)
}

func (r Record) valid() bool {
	return visible(r.Namespace, 63) && visible(r.Name, 253) && visible(r.InstallationID, 128) &&
		validUID(r.UID) && r.ResourceVersion != "0" && visible(r.ResourceVersion, 512)
}

func (m Marker) valid(record Record) bool {
	systemID, err := strconv.ParseUint(m.SystemIdentifier, 10, 64)
	return m.AdmissionUID == record.UID && m.InstallationID == record.InstallationID && hexProof(m.Nonce) &&
		err == nil && systemID != 0 && strconv.FormatUint(systemID, 10) == m.SystemIdentifier && m.DatabaseOID != 0 &&
		m.Timeline == initialTimeline
}

func (s InstanceStorage) valid() bool {
	return validUID(s.ClaimUID) && validUID(s.VolumeUID) && validUID(s.NodeUID)
}

func (p Placement) valid() bool {
	return p.PrimaryFailureDomain != p.StandbyFailureDomain && visible(p.PrimaryFailureDomain, 256) && visible(p.StandbyFailureDomain, 256)
}

func (p IntakeReceipts) valid() bool {
	return hexProof(p.FreshStorageSHA256) && hexProof(p.InitDBSHA256) && hexProof(p.WriterFenceSHA256)
}

func validUID(raw string) bool {
	id, err := uuid.Parse(raw)
	return err == nil && id != uuid.Nil && id.String() == raw
}

func hexProof(raw string) bool {
	if len(raw) != 64 {
		return false
	}
	decoded, err := hex.DecodeString(raw)
	return err == nil && hex.EncodeToString(decoded) == raw && !bytes.Equal(decoded, make([]byte, 32))
}

func visible(raw string, limit int) bool {
	if raw == "" || len(raw) > limit {
		return false
	}
	for i := range len(raw) {
		if raw[i] <= ' ' || raw[i] > '~' {
			return false
		}
	}
	return true
}

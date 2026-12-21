// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package cliintent records the immutable input and confirmed outcome of an Iori CLI mutation.
package cliintent

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/validate/nameform"
	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	formatVersion   = 1
	EncodingVersion = 1
	vaultVersion    = 2
	maxRecordBytes  = 32 << 10
	maxBodyBytes    = 256 << 10
	maxPathBytes    = 4096
)

var (
	ErrExists           = errors.New("Iori intent file already exists. Use resume or a new path")
	ErrNotFound         = errors.New("Iori intent file does not exist")
	ErrUnsafeFile       = errors.New("Iori intent needs a private regular file in a protected directory")
	ErrInvalidRecord    = errors.New("invalid or unsupported Iori intent record")
	ErrIdentityMismatch = errors.New("Iori intent origin or Kaname identity does not match")
	ErrBodyMismatch     = errors.New("Iori intent target or stable request body does not match")
	ErrInvalidReceipt   = errors.New("invalid or inconsistent Iori intent receipt")
	ErrInvalidAttempt   = errors.New("invalid Iori intent attempt metadata")
	ErrIntegrity        = errors.New("Iori Vault intent or its local integrity key cannot be verified")
	ErrStorage          = errors.New("cannot access or durably update the Iori intent file")
	ErrClosed           = errors.New("Iori intent journal is closed")
	ErrUnsupported      = errors.New("protected Iori intent files are unsupported on this platform")

	kanameID        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)
	environmentID   = regexp.MustCompile(`^ien-[0-9a-hjkmnp-tv-z]{17}$`)
	applicationID   = regexp.MustCompile(`^iap-[0-9a-hjkmnp-tv-z]{17}$`)
	idempotencyKey  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{15,127}$`)
	preconditionKey = regexp.MustCompile(`^[A-Za-z0-9._~-]+$`)
	sha256Digest    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	correlationID   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
)

type Kind string

const (
	Deploy   Kind = "deploy"
	Rollback Kind = "rollback"
	Promote  Kind = "promote"
	Stop     Kind = "stop"
	Start    Kind = "start"
	Secret   Kind = "secret"
	Config   Kind = "config"
)

type Actor struct {
	SubjectID string `json:"subjectId"`
	ClientID  string `json:"clientId"`
}

type Target struct {
	AccountID     string `json:"accountId,omitempty"`
	ProjectID     string `json:"projectId,omitempty"`
	ApplicationID string `json:"applicationId,omitempty"`
	EnvironmentID string `json:"environmentId"`
}

func TargetFrom(address *ioriv1.EnvironmentAddress) Target {
	return Target{
		AccountID: address.GetAccountId(), ProjectID: address.GetProjectId(),
		ApplicationID: address.GetApplicationId(), EnvironmentID: address.GetEnvironmentId(),
	}
}

func (t Target) Address() *ioriv1.EnvironmentAddress {
	return &ioriv1.EnvironmentAddress{
		AccountId: t.AccountID, ProjectId: t.ProjectID,
		ApplicationId: t.ApplicationID, EnvironmentId: t.EnvironmentID,
	}
}

func (t Target) valid() bool {
	return kanameID.MatchString(t.AccountID) && kanameID.MatchString(t.ProjectID) &&
		applicationID.MatchString(t.ApplicationID) && environmentID.MatchString(t.EnvironmentID)
}

func (t Target) validPreconditionTarget() bool {
	return environmentID.MatchString(t.EnvironmentID) && t.ApplicationID == "" && t.ProjectID == "" &&
		(t.AccountID == "" || ids.IsValid(t.AccountID, "acc"))
}

type Source struct {
	SpecPath              string               `json:"specPath,omitempty"`
	PreconditionOnly      bool                 `json:"preconditionOnly,omitempty"`
	Rollback              *RollbackSource      `json:"rollback,omitempty"`
	Promotion             *PromotionSource     `json:"promotion,omitempty"`
	WorkloadState         *WorkloadStateSource `json:"workloadState,omitempty"`
	EnvironmentDeployment bool                 `json:"environmentDeployment,omitempty"`
	Copy                  *CopySource          `json:"copy,omitempty"`
}

type CopySource struct {
	Address     Target `json:"address"`
	Revision    int64  `json:"revision"`
	Digest      string `json:"digest"`
	ReuseImage  bool   `json:"reuseImage,omitempty"`
	CopyCommand bool   `json:"copyCommand,omitempty"`
}

type RollbackSource struct {
	SelectedRevision int64 `json:"selectedRevision"`
	BaseRevision     int64 `json:"baseRevision"`
	RuleVersion      int   `json:"ruleVersion"`
}

type WorkloadStateSource struct {
	BaseRevision int64 `json:"baseRevision"`
	RuleVersion  int   `json:"ruleVersion"`
}

type PromotionSource struct {
	Address              Target               `json:"address"`
	Revision             int64                `json:"revision"`
	AssignmentGeneration int64                `json:"assignmentGeneration"`
	EvaluatedAt          time.Time            `json:"evaluatedAt"`
	ObservedAt           time.Time            `json:"observedAt"`
	ReportOperationID    string               `json:"reportOperationId"`
	Components           []PromotionComponent `json:"components"`
}

type PromotionComponent struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Digest string `json:"digest"`
}

type Intent struct {
	Version           int                          `json:"version"`
	EncodingVersion   int                          `json:"encodingVersion"`
	Kind              Kind                         `json:"kind"`
	Origin            string                       `json:"origin"`
	Actor             Actor                        `json:"actor"`
	Target            Target                       `json:"target,omitzero"`
	Method            string                       `json:"method"`
	Path              string                       `json:"path"`
	IdempotencyKey    string                       `json:"idempotencyKey"`
	WritePrecondition string                       `json:"writePrecondition,omitempty"`
	BodySHA256        string                       `json:"bodySha256,omitempty"`
	Source            Source                       `json:"source,omitzero"`
	Vault             *VaultMutation               `json:"vault,omitempty"`
	Reservation       *ioriclient.ReservationInput `json:"reservation,omitempty"`
	Assignment        *ioriclient.AssignmentInput  `json:"assignment,omitempty"`
	BodyHMAC          string                       `json:"bodyHmac,omitempty"`
}

type Receipt struct {
	OperationID       string             `json:"operationId"`
	Revision          int64              `json:"revision,omitempty"`
	RequestID         string             `json:"requestId,omitempty"`
	Vault             *VaultReceipt      `json:"vault,omitempty"`
	ReservationTarget Target             `json:"reservationTarget,omitzero"`
	Assignment        *AssignmentReceipt `json:"assignment,omitempty"`
}

type Attempt struct {
	RequestID string `json:"requestId,omitempty"`
	Conflict  string `json:"conflict,omitempty"`
}

type Record struct {
	Intent
	Receipt            *Receipt            `json:"receipt,omitempty"`
	Attempt            *Attempt            `json:"attempt,omitempty"`
	RecordHMAC         string              `json:"recordHmac,omitempty"`
	NativeRegistration *NativeRegistration `json:"nativeRegistration,omitempty"`
	Recovered          bool                `json:"recovered,omitempty"`
}

// New prepares the immutable metadata from the verified identity and the exact
// encoded request. Create must publish it before the request is sent.
func New(kind Kind, origin string, actor Actor, address *ioriv1.EnvironmentAddress, precondition string, body []byte, source Source) (Intent, error) {
	canonicalOrigin, err := ioriclient.NormalizeOrigin(origin)
	if err != nil || len(body) == 0 || len(body) > maxBodyBytes {
		return Intent{}, ErrInvalidRecord
	}
	source = source.clone()
	if source.SpecPath != "" {
		source.SpecPath, err = filepath.Abs(source.SpecPath)
		if err != nil {
			return Intent{}, ErrInvalidRecord
		}
	}
	if p := source.Promotion; p != nil {
		if p.Components == nil {
			p.Components = []PromotionComponent{}
		}
		p.EvaluatedAt = p.EvaluatedAt.UTC()
		p.ObservedAt = p.ObservedAt.UTC()
		slices.SortFunc(p.Components, func(a, b PromotionComponent) int { return strings.Compare(a.ID, b.ID) })
	}
	key, err := uuid.NewRandom()
	if err != nil {
		return Intent{}, ErrStorage
	}
	target := TargetFrom(address)
	intent := Intent{
		Version: formatVersion, EncodingVersion: EncodingVersion, Kind: kind,
		Origin: canonicalOrigin, Actor: actor, Target: target, Method: http.MethodPost,
		Path: replacePath(target), IdempotencyKey: key.String(), WritePrecondition: precondition,
		BodySHA256: fingerprint(body), Source: source,
	}
	if !intent.valid() {
		return Intent{}, ErrInvalidRecord
	}
	return intent, nil
}

func (i Intent) CheckIdentity(origin string, actor Actor) error {
	canonicalOrigin, err := ioriclient.NormalizeOrigin(origin)
	if err != nil || canonicalOrigin != i.Origin || actor != i.Actor {
		return ErrIdentityMismatch
	}
	return nil
}

func (i Intent) CheckBody(target Target, body []byte) error {
	if target != i.Target || len(body) == 0 || len(body) > maxBodyBytes || fingerprint(body) != i.BodySHA256 {
		return ErrBodyMismatch
	}
	return nil
}

func (i Intent) valid() bool {
	kind, subject, _ := strings.Cut(i.Actor.SubjectID, ":")
	if i.EncodingVersion != EncodingVersion || (kind != "user" && kind != "service_account") ||
		!kanameID.MatchString(subject) || !kanameID.MatchString(i.Actor.ClientID) || !idempotencyKey.MatchString(i.IdempotencyKey) {
		return false
	}
	origin, err := ioriclient.NormalizeOrigin(i.Origin)
	if err != nil || origin != i.Origin {
		return false
	}
	if i.Kind == AssignController {
		if i.Version != formatVersion || i.Method != http.MethodPost || i.Reservation != nil ||
			i.Vault != nil || i.BodyHMAC != "" || i.WritePrecondition != "" || i.Target != (Target{}) || i.Source != (Source{}) {
			return false
		}
		_, err := i.AssignmentRequest()
		return err == nil
	}
	if i.Assignment != nil {
		return false
	}
	if i.Version == vaultVersion {
		return i.validVault()
	}
	if i.Version != formatVersion {
		return false
	}
	if i.Kind == ReserveApplication || i.Kind == ReserveEnvironment {
		return i.validReservation()
	}
	if i.Reservation != nil || i.Vault != nil || i.BodyHMAC != "" ||
		i.Method != http.MethodPost || i.Path != replacePath(i.Target) ||
		len(i.WritePrecondition) < 16 || len(i.WritePrecondition) > 2048 || !preconditionKey.MatchString(i.WritePrecondition) ||
		!sha256Digest.MatchString(i.BodySHA256) {
		return false
	}
	source := i.Source
	if source.EnvironmentDeployment && (i.Kind != Deploy || source.PreconditionOnly) {
		return false
	}
	if from := source.Copy; from != nil && (i.Kind != Deploy || source.PreconditionOnly || source.EnvironmentDeployment ||
		!from.Address.valid() || from.Address.EnvironmentID == i.Target.EnvironmentID || from.Revision <= 0 || !sha256Digest.MatchString(from.Digest)) {
		return false
	}
	if (i.Kind == Stop || i.Kind == Start) != (source.WorkloadState != nil) {
		return false
	}
	if source.PreconditionOnly {
		if i.Kind != Deploy || !i.Target.validPreconditionTarget() {
			return false
		}
	} else if !i.Target.valid() {
		return false
	}
	switch i.Kind {
	case Deploy:
		return (validAbsolutePath(source.SpecPath) || source.Copy != nil && source.SpecPath == "") &&
			source.Rollback == nil && source.Promotion == nil
	case Rollback:
		r := source.Rollback
		return source.SpecPath == "" && source.Promotion == nil && r != nil && r.SelectedRevision > 0 &&
			r.BaseRevision >= r.SelectedRevision && r.RuleVersion > 0
	case Promote:
		return validAbsolutePath(source.SpecPath) && source.Rollback == nil && source.Promotion.valid(i.Target)
	case Stop, Start:
		return source.SpecPath == "" && source.Rollback == nil && source.Promotion == nil &&
			source.WorkloadState.BaseRevision > 0 && source.WorkloadState.RuleVersion > 0
	default:
		return false
	}
}

func (p *PromotionSource) valid(target Target) bool {
	if p == nil || !p.Address.valid() || p.Address.EnvironmentID == target.EnvironmentID || p.Revision <= 0 ||
		p.AssignmentGeneration <= 0 || p.EvaluatedAt.IsZero() || p.ObservedAt.IsZero() ||
		!ids.IsValid(p.ReportOperationID, "ior") || p.Components == nil || len(p.Components) > 32 {
		return false
	}
	for i, part := range p.Components {
		if !nameform.OK(part.ID) || (part.Kind != "web" && part.Kind != "worker") ||
			!sha256Digest.MatchString(part.Digest) || (i > 0 && part.ID <= p.Components[i-1].ID) {
			return false
		}
	}
	return true
}

func (s Source) clone() Source {
	if s.Copy != nil {
		s.Copy = new(*s.Copy)
	}
	if s.Rollback != nil {
		s.Rollback = new(*s.Rollback)
	}
	if s.Promotion != nil {
		s.Promotion = new(*s.Promotion)
		s.Promotion.Components = slices.Clone(s.Promotion.Components)
	}
	if s.WorkloadState != nil {
		s.WorkloadState = new(*s.WorkloadState)
	}
	return s
}

func (r Record) clone() Record {
	r.Source = r.Source.clone()
	if r.Vault != nil {
		r.Vault = new(*r.Vault)
	}
	if r.Reservation != nil {
		r.Reservation = new(*r.Reservation)
	}
	if r.Assignment != nil {
		r.Assignment = new(*r.Assignment)
	}
	if r.Receipt != nil {
		r.Receipt = new(*r.Receipt)
		if r.Receipt.Vault != nil {
			r.Receipt.Vault = new(*r.Receipt.Vault)
		}
		if r.Receipt.Assignment != nil {
			r.Receipt.Assignment = new(*r.Receipt.Assignment)
		}
	}
	if r.Attempt != nil {
		r.Attempt = new(*r.Attempt)
	}
	if r.NativeRegistration != nil {
		r.NativeRegistration = new(*r.NativeRegistration)
	}
	return r
}

func (r Receipt) valid(intent Intent) bool {
	if !ids.IsValid(r.OperationID, "ior") || !validCorrelation(r.RequestID) {
		return false
	}
	if intent.Kind == AssignController {
		return r.Assignment != nil && intent.Assignment != nil && r.Revision == 0 && r.Vault == nil &&
			r.ReservationTarget == (Target{}) && r.Assignment.Target.valid() &&
			r.Assignment.Target.EnvironmentID == intent.Assignment.EnvironmentID &&
			r.Assignment.Generation == intent.Assignment.ExpectedGeneration+1
	}
	if r.Assignment != nil {
		return false
	}
	if intent.Reservation != nil {
		return r.Revision == 0 && r.Vault == nil && intent.matchesReservation(r.ReservationTarget)
	}
	if r.ReservationTarget != (Target{}) {
		return false
	}
	if intent.Version == vaultVersion {
		return r.Revision == 0 && intent.Vault.matchesReceipt(intent.Kind, r.Vault)
	}
	return r.Revision > 0 && r.Vault == nil
}

func (a Attempt) valid(intent Intent) bool {
	if !validCorrelation(a.RequestID) {
		return false
	}
	if a.Conflict == "" {
		return a.RequestID != ""
	}
	return intent.AllowsConflict(a.Conflict)
}

// AllowsConflict reports whether a reason is an established conflict for this intent.
func (i Intent) AllowsConflict(reason string) bool {
	switch reason {
	case "IDEMPOTENCY_CONFLICT":
		return true
	case "SPEC_CONFLICT":
		return i.Kind == Deploy || i.Kind == Rollback || i.Kind == Promote || i.Kind == Stop || i.Kind == Start
	case "ASSIGNMENT_CONFLICT":
		return i.Kind == AssignController || i.Kind == Deploy || i.Kind == Promote
	case "VAULT_VERSION_CONFLICT":
		return i.Kind == Secret || i.Kind == Config
	case "NAME_CONFLICT":
		return i.Kind == Secret || i.Kind == Config || i.Kind == ReserveApplication || i.Kind == ReserveEnvironment
	case "":
		return false
	default:
		return false
	}
}

func validCorrelation(id string) bool {
	return id == "" || correlationID.MatchString(id)
}

func validAbsolutePath(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && len(path) <= maxPathBytes && utf8.ValidString(path) &&
		strings.IndexFunc(path, unicode.IsControl) == -1
}

func replacePath(target Target) string {
	return "/iori/v1/environments/" + target.EnvironmentID + ":replaceSpec"
}

func fingerprint(body []byte) string {
	hash := sha256.Sum256(body)
	return "sha256:" + hex.EncodeToString(hash[:])
}

func encode(record Record) ([]byte, error) {
	if (record.Recovered && (record.Receipt == nil || record.Reservation == nil || record.Reservation.RecoveryProfile == "" ||
		record.NativeRegistration == nil || record.Attempt != nil)) ||
		!record.Intent.valid() || (record.Receipt != nil && !record.Receipt.valid(record.Intent)) ||
		(record.Attempt != nil && !record.Attempt.valid(record.Intent)) ||
		(record.NativeRegistration != nil && !record.NativeRegistration.valid(record)) ||
		(record.Version == vaultVersion && !vaultDigest.MatchString(record.RecordHMAC)) ||
		(record.Version != vaultVersion && record.RecordHMAC != "") {
		return nil, ErrInvalidRecord
	}
	raw, err := json.Marshal(record)
	if err != nil || len(raw)+1 > maxRecordBytes {
		return nil, ErrInvalidRecord
	}
	return append(raw, '\n'), nil
}

func decode(raw []byte) (Record, error) {
	var record Record
	if len(raw) > maxRecordBytes || !utf8.Valid(raw) || json.Unmarshal(raw, &record) != nil {
		return Record{}, ErrInvalidRecord
	}
	canonical, err := encode(record)
	if err != nil {
		return Record{}, err
	}
	// Each format has one encoding apart from whitespace. This rejects unknown,
	// duplicate and case-alias keys, omitted mandatory data and trailing values.
	var compact bytes.Buffer
	if json.Compact(&compact, raw) != nil || !bytes.Equal(compact.Bytes(), canonical[:len(canonical)-1]) {
		return Record{}, ErrInvalidRecord
	}
	return record, nil
}

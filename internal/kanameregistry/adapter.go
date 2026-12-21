// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package kanameregistry translates Iori's registration reads to the native
// Kaname registration domain.
package kanameregistry

import (
	"context"
	"errors"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/registrationversion"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
)

var (
	ErrUnavailable      = errors.New("Kaname registration unavailable")
	ErrPermissionDenied = errors.New("Kaname registration reader denied")
	errConfiguration    = errors.New("invalid Kaname registration adapter configuration")
	errReservation      = errors.New("invalid registration reservation source version")

	kanameID             = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)
	applicationIDPattern = regexp.MustCompile(`^iap-[0-9a-hjkmnp-tv-z]{17}$`)
	environmentIDPattern = regexp.MustCompile(`^ien-[0-9a-hjkmnp-tv-z]{17}$`)
	modelDigest          = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
)

// ModelPin is also the wire format of the model in a CNPG migration proof.
// The strict configuration decoder requires the exact, case-sensitive names.
type ModelPin struct {
	Revision string `json:"Revision"`
	Digest   string `json:"Digest"`
}

// Query describes the exact comparison predicate sent to Kaname. Project
// discovery leaves AccountID, Ancestors and SourceVersion empty.
type Query struct {
	Object, AccountID, ProjectID string
	Ancestors                    []string
	SourceVersion                string
	ExpectedNativeCreator        string
	Model                        ModelPin
	TraceID                      string
}

type Outcome string

const (
	Confirmed         Outcome = "CONFIRMED"
	NeverRegistered   Outcome = "NEVER_REGISTERED"
	MissingOrMismatch Outcome = "MISSING_OR_MISMATCH"
	Unavailable       Outcome = "UNAVAILABLE"
	PermissionDenied  Outcome = "PERMISSION_DENIED"
)

// Snapshot holds facts read by Kaname from its authoritative registration
// state. HistoryComplete attests the lifecycle history for NeverRegistered.
type Snapshot struct {
	Object, AccountID, ProjectID string
	Ancestors                    []string
	SourceVersion                string
	Model                        ModelPin
	ObservedAt                   time.Time
	Active                       bool
	HistoryComplete              bool
	NativeCreatorMatched         bool
}

type Result struct {
	Outcome  Outcome
	Snapshot *Snapshot
}

// Reader is the domain boundary for the owner-delivered native client. A
// transport implementation supplies the scoped mTLS call, honors the deadline
// and maps the pinned Kaname API response. Snapshot fields come from the response.
type Reader interface {
	CheckRegistration(context.Context, Query) (Result, error)
}

// Reservations reads the original local App or Env reservation and its
// current confirmation flags.
type Reservations interface {
	GetRegistration(context.Context, string, string) (store.Registration, error)
}

type Adapter struct {
	reader       Reader
	reservations Reservations
	model        ModelPin
	timeout      time.Duration
	now          func() time.Time
}

var (
	_ service.Registration            = (*Adapter)(nil)
	_ service.ReservationAuthority    = (*Adapter)(nil)
	_ service.RegistrationReader      = (*Adapter)(nil)
	_ service.VaultRegistrationReader = (*Adapter)(nil)
	_ vaultgrant.ModelReader          = vaultModel{}
)

func New(reader Reader, reservations Reservations, pin ModelPin, timeout time.Duration) (*Adapter, error) {
	if !configured(reservations) {
		return nil, errConfiguration
	}
	a, err := newSnapshotReader(reader, pin, timeout)
	if err != nil {
		return nil, err
	}
	a.reservations = reservations
	return a, nil
}

func newSnapshotReader(reader Reader, pin ModelPin, timeout time.Duration) (*Adapter, error) {
	revision, err := strconv.ParseInt(pin.Revision, 10, 64)
	if !configured(reader) || timeout <= 0 || err != nil || revision <= 0 ||
		strconv.FormatInt(revision, 10) != pin.Revision || !modelDigest.MatchString(pin.Digest) {
		return nil, errConfiguration
	}
	return &Adapter{reader: reader, model: pin, timeout: timeout, now: time.Now}, nil
}

func configured(dependency any) bool {
	value := reflect.ValueOf(dependency)
	switch value.Kind() {
	case reflect.Invalid:
		return false
	case reflect.Chan, reflect.Func, reflect.Map, reflect.Pointer, reflect.Slice:
		return !value.IsNil()
	default:
		return true
	}
}

func (a *Adapter) ResolveProject(ctx context.Context, id string) (service.ProjectReference, bool, error) {
	if !kanameID.MatchString(id) {
		return service.ProjectReference{}, false, unavailable()
	}
	result, err := a.read(ctx, Query{Object: "project:" + id, ProjectID: id})
	if err != nil || result.Outcome != Confirmed {
		return service.ProjectReference{}, false, err
	}
	return service.ProjectReference{AccountID: result.Snapshot.AccountID, ProjectID: result.Snapshot.ProjectID}, true, nil
}

// Confirmed checks the native registration of the Environment. The service
// also asks this for a pending local Environment to classify write failures.
func (a *Adapter) Confirmed(ctx context.Context, address store.Address) (bool, error) {
	return a.confirmed(ctx, "environment", address, false)
}

func (a *Adapter) ApplicationConfirmed(ctx context.Context, address store.Address) (bool, error) {
	return a.confirmed(ctx, "application", address, true)
}

func (a *Adapter) confirmed(ctx context.Context, kind string, address store.Address, requireConfirmed bool) (bool, error) {
	query, ok := scopedQuery(kind, address, "")
	if !ok {
		return false, unavailable()
	}
	source, found, err := a.reservationVersion(ctx, kind, address, requireConfirmed)
	if err != nil || !found {
		return false, err
	}
	query.SourceVersion = source
	result, err := a.read(ctx, query)
	return result.Outcome == Confirmed, err
}

// CheckRegistration checks the exact reservation or native Vault child.
// A Vault child requires an independently confirmed Environment.
func (a *Adapter) CheckRegistration(ctx context.Context, input service.RegistrationQuery) (service.RegistrationSnapshot, error) {
	kind := "application"
	if input.Address.EnvironmentID != "" {
		kind = "environment"
	}
	query, ok := scopedQuery(kind, input.Address, "")
	objectType, itemID, _ := strings.Cut(input.Object, ":")
	vaultChild := objectType == "iori_config" || objectType == "iori_secret"
	if vaultChild {
		if input.ExpectedNativeCreator == "" {
			return service.RegistrationSnapshot{}, unavailable()
		}
		query, ok = vaultQuery(strings.TrimPrefix(objectType, "iori_"), input.Address, itemID)
	}
	if !ok || query.Object != input.Object || !slices.Equal(query.Ancestors, input.Ancestors) ||
		!a.matchesPin(input.ModelRevision, input.ModelDigest) || !kanameID.MatchString(input.TraceID) {
		return service.RegistrationSnapshot{}, unavailable()
	}
	source, found, err := a.reservationVersion(ctx, kind, input.Address, vaultChild)
	if err != nil {
		return service.RegistrationSnapshot{}, err
	}
	if !found {
		return service.RegistrationSnapshot{}, unavailable()
	}
	if input.ExpectedNativeCreator == "" {
		if source != input.SourceVersion {
			return service.RegistrationSnapshot{}, unavailable()
		}
	} else {
		userID, isUser := strings.CutPrefix(input.ExpectedNativeCreator, "user:")
		if !isUser || !kanameID.MatchString(userID) || !validVersion(input.SourceVersion) {
			return service.RegistrationSnapshot{}, unavailable()
		}
	}
	query.SourceVersion, query.TraceID = input.SourceVersion, input.TraceID
	query.ExpectedNativeCreator = input.ExpectedNativeCreator
	result, err := a.read(ctx, query)
	if err != nil {
		return service.RegistrationSnapshot{}, err
	}
	if result.Outcome == MissingOrMismatch {
		return service.RegistrationSnapshot{Outcome: service.RegistrationMismatch}, nil
	}
	fact := result.Snapshot
	return service.RegistrationSnapshot{
		Outcome: service.RegistrationConfirmed, ObservedAt: fact.ObservedAt, NativeCreatorMatched: fact.NativeCreatorMatched,
		RegistrationQuery: service.RegistrationQuery{
			Object: fact.Object, Address: input.Address, Ancestors: slices.Clone(fact.Ancestors),
			SourceVersion: fact.SourceVersion, ModelRevision: fact.Model.Revision, ModelDigest: fact.Model.Digest, TraceID: query.TraceID,
		},
	}, nil
}

func (a *Adapter) CheckVaultRegistration(ctx context.Context, input service.VaultRegistrationQuery) (service.VaultRegistrationQuery, service.VaultRegistrationState, error) {
	query, ok := vaultQuery(input.Kind, input.Address, input.ItemID)
	if !ok || !validVersion(input.SourceVersion) {
		return service.VaultRegistrationQuery{}, "", unavailable()
	}
	query.SourceVersion = input.SourceVersion
	result, err := a.read(ctx, query)
	if err != nil {
		return service.VaultRegistrationQuery{}, "", err
	}
	switch result.Outcome {
	case Confirmed:
		return input, service.VaultRegistered, nil
	case NeverRegistered:
		return input, service.VaultPending, nil
	case MissingOrMismatch:
		return input, service.VaultRegistrationAbsent, nil
	default:
		return service.VaultRegistrationQuery{}, "", unavailable()
	}
}

// VaultModel exposes the same native reader through the grant issuer's
// registration interface.
func (a *Adapter) VaultModel() vaultgrant.ModelReader {
	return vaultModel{adapter: a}
}

type vaultModel struct{ adapter *Adapter }

func (m vaultModel) CheckRegistration(ctx context.Context, input vaultgrant.RegistrationQuery) (vaultgrant.RegistrationFact, error) {
	a := m.adapter
	if !a.matchesPin(input.ModelRevision, input.ModelDigest) || !validVersion(input.SourceVersion) {
		return vaultgrant.RegistrationFact{}, unavailable()
	}
	kind, id, _ := strings.Cut(strings.TrimPrefix(input.Object, "iori_"), ":")
	reservation := kind == "application" || kind == "environment"
	var query Query
	var ok bool
	if reservation {
		query, ok = scopedQuery(kind, input.Address, "")
	} else {
		query, ok = vaultQuery(kind, input.Address, id)
	}
	if !ok || query.Object != input.Object {
		return vaultgrant.RegistrationFact{}, unavailable()
	}
	if reservation {
		source, found, err := a.reservationVersion(ctx, kind, input.Address, true)
		if err != nil {
			return vaultgrant.RegistrationFact{}, err
		}
		if !found || source != input.SourceVersion {
			return vaultgrant.RegistrationFact{}, unavailable()
		}
	}
	query.SourceVersion = input.SourceVersion
	result, err := a.read(ctx, query)
	if err != nil {
		return vaultgrant.RegistrationFact{}, err
	}
	model := a.model
	if result.Snapshot != nil {
		model = result.Snapshot.Model
	}
	return vaultgrant.RegistrationFact{
		Query: input, Registered: result.Outcome == Confirmed, ModelRevision: model.Revision, ModelDigest: model.Digest,
	}, nil
}

func (a *Adapter) matchesPin(revision, digest string) bool {
	return a.model == (ModelPin{Revision: revision, Digest: digest})
}

func (a *Adapter) reservationVersion(ctx context.Context, kind string, address store.Address, requireConfirmed bool) (string, bool, error) {
	rpc, id := store.ConfirmApplicationRPC, address.ApplicationID
	if kind == "environment" {
		rpc, id = store.ConfirmEnvironmentRPC, address.EnvironmentID
	}
	row, err := a.reservations.GetRegistration(ctx, rpc, id)
	if ctx.Err() != nil {
		return "", false, apierror.DependencyFor(apierror.SourcePostgreSQL, ctx.Err())
	}
	if errors.Is(err, store.ErrNotFound) {
		return "", false, nil
	}
	if err != nil {
		return "", false, apierror.DependencyFor(apierror.SourcePostgreSQL, err)
	}
	if row.Address != address || (requireConfirmed && !row.Confirmed) || (kind == "environment" && !row.ParentConfirmed) {
		return "", false, nil
	}
	version := row.CreatedAt.UTC().Truncate(time.Second).Format(time.RFC3339)
	if !row.NativeSourceVersion.IsZero() {
		version = registrationversion.Format(row.NativeSourceVersion)
	}
	if !validVersion(version) {
		return "", false, apierror.DependencyFor(apierror.SourcePostgreSQL, errReservation)
	}
	return version, true, nil
}

func validVersion(value string) bool {
	_, valid := registrationversion.Parse(value)
	return valid
}

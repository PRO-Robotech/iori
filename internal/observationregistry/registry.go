// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package observationregistry stores verified observation bindings and durable
// VictoriaLogs tenant reservations. The publisher owns the authorization and
// uses Kubernetes resourceVersion to commit a whole snapshot atomically.
package observationregistry

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"reflect"
	"strings"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
	"github.com/PRO-Robotech/iori/internal/observationregistry/contract"
	"github.com/PRO-Robotech/iori/internal/spec"
)

const (
	Version = 1
	// MaxBytes is the exclusive limit for the serialized ConfigMap data entry.
	MaxBytes = 900 << 10
)

var (
	ErrInvalid         = errors.New("invalid observation registry")
	ErrTooLarge        = errors.New("observation registry byte limit reached")
	ErrConflict        = errors.New("observation binding conflict")
	ErrStale           = errors.New("stale observation binding")
	ErrTenantExhausted = errors.New("VictoriaLogs tenant numbers exhausted")
)

type Tenant = contract.Tenant

type reservation struct {
	ProjectID string `json:"project_id"`
	Tenant
}

// Route is the verified route and its reserved VictoriaLogs tenant.
type Route struct {
	kubeobserve.ManagedHTTPSAccessLogBinding
	Tenant Tenant
}

// Registry is an immutable snapshot safe for concurrent readers. Mutations
// return a new snapshot for a conditional write. A retry after a write
// conflict must reread the registry and recheck current assignment authority.
type Registry struct {
	data document
}

type document struct {
	Version              int                           `json:"version"`
	Tenants              map[string]reservation        `json:"tenants"`
	Routes               map[string]routeRecord        `json:"routes"`
	Revoked              map[string]routeStamp         `json:"revoked"`
	Workloads            map[string]WorkloadBinding    `json:"workloads,omitempty"`
	DatabaseLogs         map[string]DatabaseLogBinding `json:"database_logs,omitempty"`
	MetricRoutes         map[string]metricRoute        `json:"metric_routes,omitempty"`
	MetricRevoked        map[string]int64              `json:"metric_revoked,omitempty"`
	MetricDestinationUID kubeobserve.UID               `json:"metric_destination_uid,omitempty"`
	MetricProjection     *metricProjection             `json:"metric_projection,omitempty"`
}

// New returns the empty v1 snapshot for initial enrollment.
func New() *Registry {
	return &Registry{data: document{
		Version: Version,
		Tenants: make(map[string]reservation),
		Routes:  make(map[string]routeRecord),
		Revoked: make(map[string]routeStamp),
	}}
}

// Decode validates the entire wire snapshot before returning it. The strict
// object parser rejects repeated keys and the round trip enforces exact fields.
func Decode(data []byte) (*Registry, error) {
	if len(data) >= MaxBytes {
		return nil, ErrTooLarge
	}
	fields, err := nativecreate.DecodeObject(data)
	if err != nil {
		return nil, ErrInvalid
	}
	var decoded document
	if err := json.Unmarshal(data, &decoded); err != nil {
		return nil, ErrInvalid
	}
	if err := decoded.validate(); err != nil {
		return nil, err
	}
	registry := &Registry{data: decoded}
	canonical, err := registry.Encode()
	if err != nil {
		return nil, err
	}
	expected, err := nativecreate.DecodeObject(canonical)
	if err != nil || !reflect.DeepEqual(fields, expected) {
		return nil, ErrInvalid
	}
	return registry, nil
}

// Encode emits one deterministic, size-bounded v1 JSON line. Vector consumes
// each Kubernetes projected-volume replacement as a complete record. Without
// LF, the file source would keep the new snapshot pending until another write.
func (r *Registry) Encode() ([]byte, error) {
	if !r.initialized() {
		return nil, ErrInvalid
	}
	data, err := json.Marshal(r.data)
	if err != nil {
		return nil, ErrInvalid
	}
	if len(data)+1 >= MaxBytes {
		return nil, ErrTooLarge
	}
	return append(data, '\n'), nil
}

func (r *Registry) initialized() bool {
	return r != nil && r.data.Version == Version
}

func (r *Registry) writable() bool {
	return r.initialized() && r.data.MetricProjection == nil
}

func checked(data document) (*Registry, error) {
	if err := data.validate(); err != nil {
		return nil, err
	}
	r := &Registry{data: data}
	if _, err := r.Encode(); err != nil {
		return nil, err
	}
	return r, nil
}

func (d document) validate() error {
	if d.Version != Version || d.Tenants == nil || d.Routes == nil || d.Revoked == nil {
		return ErrInvalid
	}
	if err := validateTenants(d.Tenants); err != nil {
		return err
	}
	if err := d.validateWorkloads(); err != nil {
		return err
	}
	if err := d.validateDatabaseLogs(); err != nil {
		return err
	}
	if err := d.validateRoutes(); err != nil {
		return err
	}
	if err := d.validateMetricRoutes(); err != nil {
		return err
	}
	return d.validateProjection()
}

// TenantForVerified proposes a durable tenant for an authorized binding. It
// reuses the Account number and advances the highest Application number for
// that Account. Upsert reserves the pair and publishes the route in one snapshot.
func (r *Registry) TenantForVerified(binding kubeobserve.ManagedHTTPSAccessLogBinding) (Tenant, error) {
	if err := r.checkObservation(binding.Digest, recordFor(binding)); err != nil {
		return Tenant{}, err
	}
	return r.tenantFor(binding.Address)
}

func (r *Registry) tenantFor(address kubeobserve.RouteReferenceAddress) (Tenant, error) {
	if existing, ok := r.data.Tenants[tenantKey(address.AccountID, address.ApplicationID)]; ok {
		if existing.ProjectID != address.ProjectID {
			return Tenant{}, ErrConflict
		}
		return existing.Tenant, nil
	}
	var accountNumber, lastAccountNumber, lastProjectNumber uint32
	for key, existing := range r.data.Tenants {
		lastAccountNumber = max(lastAccountNumber, existing.Tenant.AccountID)
		account, _, _ := strings.Cut(key, "/")
		if account == address.AccountID {
			accountNumber = existing.Tenant.AccountID
			lastProjectNumber = max(lastProjectNumber, existing.Tenant.ProjectID)
		}
	}
	if accountNumber == 0 {
		if lastAccountNumber == math.MaxUint32 {
			return Tenant{}, ErrTenantExhausted
		}
		accountNumber = lastAccountNumber + 1
	}
	if lastProjectNumber == math.MaxUint32 {
		return Tenant{}, ErrTenantExhausted
	}
	return Tenant{AccountID: accountNumber, ProjectID: lastProjectNumber + 1}, nil
}

// Upsert consumes a binding from the trusted current-assignment observer. An
// identical repeat returns the current snapshot. Replacing a route lifetime
// requires retiring the previous one and observing a newer assignment.
func (r *Registry) Upsert(binding kubeobserve.ManagedHTTPSAccessLogBinding, tenant Tenant) (*Registry, error) {
	route := recordFor(binding)
	if tenant.AccountID == 0 || tenant.ProjectID == 0 {
		return nil, ErrInvalid
	}
	if err := r.checkObservation(binding.Digest, route); err != nil {
		return nil, err
	}
	key := tenantKey(binding.Address.AccountID, binding.Address.ApplicationID)
	reserved := reservation{ProjectID: binding.Address.ProjectID, Tenant: tenant}
	previous, registered := r.data.Tenants[key]
	if registered && previous != reserved {
		return nil, ErrConflict
	}
	if route == r.data.Routes[binding.Digest] {
		return r, nil
	}

	next := r.data
	if !registered {
		next.Tenants = maps.Clone(next.Tenants)
		next.Tenants[key] = reserved
	}
	next.Routes = maps.Clone(next.Routes)
	next.Routes[binding.Digest] = route
	return checked(next)
}

func (r *Registry) checkObservation(digest string, route routeRecord) error {
	if !r.writable() || !validDigest(digest) || !route.valid() {
		return ErrInvalid
	}
	if _, revoked := r.data.Revoked[digest]; revoked {
		return ErrStale
	}
	if active, ok := r.data.Routes[digest]; ok {
		if !route.sameLifetime(active) {
			return ErrConflict
		}
		if !route.follows(active) {
			return ErrStale
		}
	}
	return nil
}

// Revoke retires the exact active HTTPRoute UID and assignment version. The
// tombstone denies replay, and a repeat of that same retirement is idempotent.
func (r *Registry) Revoke(digest, routeUID string, version kubeobserve.ManagedHTTPSRevision) (*Registry, error) {
	return r.retireRoute(digest, routeUID, version, true)
}

func (r *Registry) retireRoute(digest, routeUID string, version kubeobserve.ManagedHTTPSRevision, withdraw bool) (*Registry, error) {
	if !r.writable() || !validDigest(digest) || !validUID(routeUID) || !revision(version).valid() {
		return nil, ErrInvalid
	}
	next := r.data
	if retired, ok := next.Revoked[digest]; !ok || !retired.matches(routeUID, version) {
		active, ok := next.Routes[digest]
		if !ok || !active.matches(routeUID, version) {
			return nil, ErrStale
		}
		next.Routes = maps.Clone(next.Routes)
		delete(next.Routes, digest)
		next.Revoked = maps.Clone(next.Revoked)
		next.Revoked[digest] = active.routeStamp
	} else {
		_, marked := next.MetricRevoked[digest]
		_, observed := next.MetricRoutes[digest]
		if !withdraw || marked || !observed {
			return r, nil
		}
	}
	if _, observed := next.MetricRoutes[digest]; withdraw && observed {
		next.setMetricRevoked(digest, 0)
	}
	return checked(next)
}

// LookupRoute uses the authenticated Gateway namespace and name together with
// the reported HTTPRoute namespace, name and digest in one snapshot.
func (r *Registry) LookupRoute(digest, gatewayNamespace, gatewayName, routeNamespace, routeName string) (Route, bool) {
	if !r.initialized() {
		return Route{}, false
	}
	record, ok := r.data.Routes[digest]
	if !ok || record.GatewayNamespace != gatewayNamespace || record.GatewayName != gatewayName ||
		record.RouteNamespace != routeNamespace || record.RouteName != routeName {
		return Route{}, false
	}
	tenant, ok := r.LookupTenant(record.AccountID, record.ApplicationID)
	if !ok {
		return Route{}, false
	}
	return Route{ManagedHTTPSAccessLogBinding: record.binding(digest), Tenant: tenant}, true
}

// UnseenDigest distinguishes a potentially delayed publication from a
// mismatch against a live record or an irrevocably retired binding. An
// unknown digest does not authorize attribution of any event.
func (r *Registry) UnseenDigest(digest string) bool {
	if r == nil || !r.initialized() || !validDigest(digest) {
		return false
	}
	_, active := r.data.Routes[digest]
	_, retired := r.data.Revoked[digest]
	return !active && !retired
}

// LookupTenant resolves the durable tenant for an already authorized Account
// and Application, including historical logs after all their routes retire.
func (r *Registry) LookupTenant(accountID, applicationID string) (Tenant, bool) {
	if !r.initialized() || !spec.ValidComponentID(accountID) || !jwsv1.ValidApplicationID(applicationID) {
		return Tenant{}, false
	}
	reserved, ok := r.data.Tenants[tenantKey(accountID, applicationID)]
	return reserved.Tenant, ok
}

func tenantKey(accountID, applicationID string) string {
	return accountID + "/" + applicationID
}

func validateTenants(reservations map[string]reservation) error {
	accounts := make(map[string]uint32)
	accountNumbers := make(map[uint32]string)
	tenants := make(map[Tenant]struct{})
	for key, reserved := range reservations {
		account, application, ok := strings.Cut(key, "/")
		if !ok || !spec.ValidComponentID(account) || !jwsv1.ValidApplicationID(application) ||
			!jwsv1.ValidID(reserved.ProjectID) || reserved.Tenant.AccountID == 0 || reserved.Tenant.ProjectID == 0 {
			return ErrInvalid
		}
		number := reserved.Tenant.AccountID
		if old := accounts[account]; old != 0 && old != number {
			return fmt.Errorf("%w: Account mapped to multiple tenant numbers", ErrConflict)
		}
		if old := accountNumbers[number]; old != "" && old != account {
			return fmt.Errorf("%w: tenant Account number mapped to multiple Accounts", ErrConflict)
		}
		if _, duplicate := tenants[reserved.Tenant]; duplicate {
			return fmt.Errorf("%w: tenant already reserved", ErrConflict)
		}
		accounts[account] = number
		accountNumbers[number] = account
		tenants[reserved.Tenant] = struct{}{}
	}
	return nil
}

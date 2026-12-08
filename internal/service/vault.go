// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"errors"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type VaultRepository interface {
	ReserveVaultIntent(context.Context, store.VaultIntentRequest) (*store.VaultIntent, error)
	CommitVaultIntent(context.Context, store.VaultIntent) (*store.VaultIntent, error)
	LocateVaultItem(context.Context, string, string) (*store.VaultItem, error)
	ReadVaultItem(context.Context, store.Address, string, string, int64) (*store.VaultItem, error)
	ReadVaultReceipt(context.Context, store.Address, string) (*store.VaultIntent, error)
	ScanVaultItems(context.Context, store.Address, string, store.CatalogQuery, func(store.VaultItem) (bool, error)) error
	AuditVaultRead(context.Context, store.VaultReadAudit) error
}

// VaultTransport uses the caller's authorization scoped to each Vault request.
type VaultTransport interface {
	Path(vaultkv.Target) (string, error)
	Write(context.Context, vaultkv.Access, vaultkv.Target, string, map[string]string) error
	Confirm(context.Context, vaultkv.Access, vaultkv.Target, string, []string) error
	HasKey(context.Context, vaultkv.Access, vaultkv.Target, string) (bool, error)
	Read(context.Context, vaultkv.Access, vaultkv.Target) (map[string]string, error)
}

type VaultRegistrationQuery struct {
	Address                     store.Address
	Kind, ItemID, SourceVersion string
}

type VaultRegistrationState string

const (
	VaultRegistered         VaultRegistrationState = "registered"
	VaultPending            VaultRegistrationState = "pending"
	VaultRegistrationAbsent VaultRegistrationState = "absent"
)

// VaultRegistrationReader confirms the current exact footprint in Kaname,
// including its source version, active ancestry and current policy model.
// Pending means authoritatively never registered for this reservation. A
// removed or mismatching footprint cannot be treated as a draft.
type VaultRegistrationReader interface {
	CheckVaultRegistration(context.Context, VaultRegistrationQuery) (VaultRegistrationQuery, VaultRegistrationState, error)
}

type vaultResources struct {
	repo         VaultRepository
	transport    VaultTransport
	registration VaultRegistrationReader
	keys         *vaultinput.KeyRing
	cursors      *CursorKeys
}

func (s *Service) WithVaultResources(repo VaultRepository, transport VaultTransport, registration VaultRegistrationReader,
	keys *vaultinput.KeyRing, cursors *CursorKeys) (*Service, error) {
	if repo == nil || transport == nil || registration == nil || keys == nil || cursors == nil {
		return nil, errors.New("vault resources require durable storage, an exact grant transport, registration and dedicated keys")
	}
	enabled := *s
	enabled.vault = &vaultResources{repo: repo, transport: transport, registration: registration, keys: keys, cursors: cursors}
	return &enabled, nil
}

type Secrets struct {
	ioriv1.UnimplementedSecretServiceServer
	service *Service
}

type Configs struct {
	ioriv1.UnimplementedConfigServiceServer
	service *Service
}

func (s *Service) Secrets() *Secrets {
	if s.vault == nil {
		return nil
	}
	return &Secrets{service: s}
}

func (s *Service) Configs() *Configs {
	if s.vault == nil {
		return nil
	}
	return &Configs{service: s}
}

type vaultKind struct {
	name, idField, prefix   string
	list, create, read      string
	update, delete, readVal string
}

var secretKind = vaultKind{
	name: "secret", idField: "/secretId", prefix: "ise",
	list: "v_listsecrets", create: "v_createsecret", read: "v_readsecret",
	update: "v_updatesecret", delete: "v_deletesecret", readVal: "v_readsecretvalue",
}

var configKind = vaultKind{
	name: "config", idField: "/configId", prefix: "icf",
	list: "v_listconfigs", create: "v_createconfig", read: "v_readconfig",
	update: "v_updateconfig", delete: "v_deleteconfig", readVal: "v_readconfigvalues",
}

func (k vaultKind) object(id string) string { return "iori_" + k.name + ":" + id }

func (s *Service) vaultRegistration(ctx context.Context, item store.VaultItem) (VaultRegistrationState, error) {
	query := VaultRegistrationQuery{Address: item.Address, Kind: item.Kind, ItemID: item.ID, SourceVersion: item.SourceVersion}
	if _, err := parseVaultSourceVersion(query.SourceVersion); err != nil {
		return "", err
	}
	snapshot, state, err := s.vault.registration.CheckVaultRegistration(ctx, query)
	if err != nil {
		return "", authorityError(err)
	}
	if ctx.Err() != nil || snapshot != query {
		return "", apierror.Dependency()
	}
	switch state {
	case VaultRegistered, VaultPending, VaultRegistrationAbsent:
		return state, nil
	default:
		return "", apierror.Dependency()
	}
}

func parseVaultSourceVersion(value string) (time.Time, error) {
	source, err := time.Parse(time.RFC3339, value)
	if err != nil || source.IsZero() || source.UTC().Format(time.RFC3339) != value {
		return time.Time{}, apierror.Dependency()
	}
	return source, nil
}

func (s *Service) locateVaultItem(ctx context.Context, caller attempt, kind vaultKind, id string, allowDeleted bool) (*store.VaultItem, error) {
	if !vaultinput.ValidItemID(kind.name, id) {
		return nil, apierror.Field(codes.InvalidArgument, "BAD_REQUEST", kind.idField, "FORMAT", "invalid Vault item ID")
	}
	item, err := s.vault.repo.LocateVaultItem(ctx, kind.name, id)
	if err != nil {
		return nil, storageError(err)
	}
	if item == nil || item.Kind != kind.name || item.ID != id || !vaultAddressMatches(caller, item.Address) ||
		(item.DeletedAt != nil && !allowDeleted) {
		return nil, apierror.NotFound()
	}
	registered, err := s.registration.Confirmed(ctx, item.Address)
	if err != nil {
		return nil, authorityError(err)
	}
	if !registered {
		return nil, apierror.NotFound()
	}
	return item, nil
}

func vaultAddressMatches(caller attempt, address store.Address) bool {
	return environmentIDPattern.MatchString(address.EnvironmentID) && validApplicationAddress(applicationAddress(address), address.ApplicationID) &&
		caller.ownerAccount(address.AccountID) == address.AccountID
}

func (s *Service) admitVaultItem(ctx context.Context, caller attempt, kind vaultKind, item store.VaultItem, relation string) error {
	return s.admitVaultItemWithVisibility(ctx, caller, kind, item, relation, "")
}

func (s *Service) admitVaultItemWithVisibility(ctx context.Context, caller attempt, kind vaultKind, item store.VaultItem,
	relation, visibleRelation string) error {
	decision := s.checkAccess(ctx, caller, kind.object(item.ID), relation, visibleRelation)
	if decision != nil && (visibleRelation == "" || status.Code(decision) != codes.PermissionDenied) {
		return decision
	}
	registration, err := s.vaultRegistration(ctx, item)
	if err != nil {
		return err
	}
	if registration != VaultRegistered {
		return apierror.NotFound()
	}
	return decision
}

func vaultMetadata(item store.VaultItem, registration string) *ioriv1.VaultItemMetadata {
	result := &ioriv1.VaultItemMetadata{
		Id: item.ID, Kind: item.Kind, Name: item.Name, Version: item.Version, Registration: registration,
		Address: &ioriv1.EnvironmentAddress{AccountId: item.Address.AccountID, ProjectId: item.Address.ProjectID,
			ApplicationId: item.Address.ApplicationID, EnvironmentId: item.Address.EnvironmentID},
		CreatedAt: timestamppb.New(item.CreatedAt), UpdatedAt: timestamppb.New(item.UpdatedAt), Keys: item.Keys,
	}
	if item.DeletedAt != nil {
		result.DeletedAt = timestamppb.New(*item.DeletedAt)
	}
	return result
}

func vaultTarget(address store.Address, kind, id string, version int64) vaultkv.Target {
	return vaultkv.Target{AccountID: address.AccountID, ProjectID: address.ProjectID, ApplicationID: address.ApplicationID,
		EnvironmentID: address.EnvironmentID, Kind: vaultkv.Kind(kind), ResourceID: id, Version: version}
}

func vaultStorageError(err error) error {
	switch {
	case errors.Is(err, store.ErrVaultIntentTerminal):
		return apierror.Detail(codes.FailedPrecondition, "OPERATION_TERMINAL", "operation is already complete", "reread_target", false)
	case errors.Is(err, store.ErrVaultVersionConflict):
		return apierror.Detail(codes.Aborted, "VAULT_VERSION_CONFLICT", "vault item version changed", "reread_target", false)
	case errors.Is(err, store.ErrVaultItemInUse):
		return apierror.Detail(codes.FailedPrecondition, "VAULT_ITEM_IN_USE", "vault item is still in use", "inspect_bindings", false)
	case errors.Is(err, store.ErrNameConflict):
		return apierror.Detail(codes.AlreadyExists, "NAME_CONFLICT", "name is already reserved", "choose_name", false)
	case errors.Is(err, store.ErrIdempotencyConflict):
		return apierror.Detail(codes.Aborted, "IDEMPOTENCY_CONFLICT", "idempotency key refers to another request", "use_new_key", false)
	default:
		return storageError(err)
	}
}

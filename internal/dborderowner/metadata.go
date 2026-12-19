// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// ApprovedDatabaseSlot is a database binding in the independently approved
// workload plan. It names the exact physical destination the plan allows.
type ApprovedDatabaseSlot struct {
	Selector              referencemeta.DatabaseWorkloadSelector
	Reference             workloaddelivery.Reference
	DatabaseBindingDigest string
}

// DatabaseWorkloadApproval is a fresh decision based on the active workload
// profile, approved Plan and current workload grants. A nil Slots slice is
// a definitive denial. Approval must cover the complete set of database slots.
type DatabaseWorkloadApproval struct {
	Scope                      workloaddelivery.Scope
	ServiceAccountID, ClientID string
	PrepareSpecDigest          string
	MeasuredAt, ExpiresAt      time.Time
	Vault                      vaultkv.Endpoint
	Slots                      []ApprovedDatabaseSlot
}

// ApproveDatabaseWorkload reads independent live evidence. An implementation
// derives approval and physical coordinates from the installed authority. The
// query's workload identity and digests are selectors, not proof of approval.
type ApproveDatabaseWorkload func(context.Context, referencemeta.DatabaseWorkloadCheck) (DatabaseWorkloadApproval, error)

// DatabaseBindingObservation reports the metadata of the exact live Vault KV
// version, including only the approved field names that still exist there.
// Empty Fields with a fresh observation is a definitive missing result.
type DatabaseBindingObservation struct {
	Vault                 vaultkv.Endpoint
	Reference             workloaddelivery.Reference
	Enrollment            databaseidentity.OpenBaoEnrollment
	Fields                []string
	MeasuredAt, ExpiresAt time.Time
}

// ObserveDatabaseBinding reads current field presence on the pinned active
// Vault from metadata only. It must check the physical version and its deletion
// state. A historical publication or an inaccessible Vault is not evidence.
type ObserveDatabaseBinding func(context.Context, Publication) (DatabaseBindingObservation, error)

// MetadataOptions supplies the JWT and Secret/Config endpoint when database
// bindings are stored in their own Environment namespace.
type MetadataOptions struct {
	EnvironmentScoped bool
	PrimaryVault      vaultkv.Endpoint
}

// MetadataAuthority combines exact permission decisions with WAL-confirmed
// bindings for the single Environment enrolled in this owner Store.
type MetadataAuthority struct {
	scope        Scope
	vault        vaultkv.Endpoint
	options      MetadataOptions
	declaration  referencemeta.DatabaseDeclarationAuthority
	workload     ApproveDatabaseWorkload
	observe      ObserveDatabaseBinding
	find         func(context.Context, Scope, string, string) (Publication, error)
	registered   CheckDatabaseRegistration
	checkSubject DatabaseSubjectCheck
}

type observedBinding struct {
	publication Publication
	observation DatabaseBindingObservation
}

// Metadata attaches the live IAM and Plan decisions needed by the roles on
// the separately enrolled mTLS handler. Either decision can be omitted when
// the corresponding route is absent. Both routes need current KV metadata.
func (r *MetadataReader) Metadata(declaration referencemeta.DatabaseDeclarationAuthority, workload ApproveDatabaseWorkload,
	observe ObserveDatabaseBinding, options ...MetadataOptions,
) (*MetadataAuthority, error) {
	if r == nil || r.store == nil || (declaration == nil && workload == nil) || observe == nil || len(options) > 1 {
		return nil, ErrInvalid
	}
	s := r.store
	var opts MetadataOptions
	if len(options) == 1 {
		opts = options[0]
	}
	if !opts.valid(s.config) {
		return nil, ErrInvalid
	}
	return &MetadataAuthority{scope: s.config.Scope, vault: s.config.Vault, options: opts, declaration: declaration,
		workload: workload, observe: observe, find: s.FindBinding}, nil
}

func (opts MetadataOptions) valid(registry Config) bool {
	if opts.EnvironmentScoped != registry.EnvironmentScoped {
		return false
	}
	if !opts.EnvironmentScoped {
		return opts.PrimaryVault == (vaultkv.Endpoint{})
	}
	primary := opts.PrimaryVault
	return primary.Validate() == nil && primary.Origin == registry.Vault.Origin && primary.AuthMode == registry.Vault.AuthMode &&
		primary.Namespace == "" && registry.Vault.Namespace != "" && registry.Vault.Namespace == registry.Scope.openBaoNamespace()
}

func (a *MetadataAuthority) CheckDatabaseDeclarations(ctx context.Context, request referencemeta.DatabaseDeclarationCheck) ([]service.BindingResult, error) {
	if a == nil || a.declaration == nil || ctx == nil || ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	if !time.Now().Before(request.Actor.ExpiresAt) {
		return nil, access.ErrUnauthenticated
	}
	results := make([]service.BindingResult, len(request.Queries))
	scoped := request.InstallationID == a.scope.InstallationID && request.Peer.Role == referencemeta.DatabaseDeclarationRole
	for i, q := range request.Queries {
		results[i].Query = q
		scoped = scoped && q.Address == a.scope.Address && q.Kind == "database"
	}
	if !scoped || len(results) == 0 {
		return results, nil
	}
	permission, err := a.declarationPermissions(ctx, request)
	if err != nil {
		return nil, err
	}
	cache := make(map[[2]string]observedBinding)
	for i, p := range permission {
		if !p.Available {
			continue
		}
		_, found, err := a.binding(ctx, cache, p.Query.SourceID, p.Query.Version, p.Query.Key, nil)
		if err != nil {
			return nil, err
		}
		results[i].Available = found
	}
	if a.registered != nil {
		checked := make(map[[2]string]bool, len(cache))
		available := false
		for i, item := range results {
			if item.Available {
				current, err := a.closeRegistration(ctx, checked, item.Query.SourceID, item.Query.Version)
				if err != nil {
					return nil, err
				}
				results[i].Available = current
				available = available || current
			}
		}
		if available {
			permission, err := a.declarationPermissions(ctx, request)
			if err != nil {
				return nil, err
			}
			for i := range results {
				results[i].Available = results[i].Available && permission[i].Available
			}
		}
	}
	if !time.Now().Before(request.Actor.ExpiresAt) {
		return nil, access.ErrUnauthenticated
	}
	if ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	now := time.Now()
	for _, fact := range cache {
		if !now.Before(fact.observation.ExpiresAt) {
			return nil, ErrUnavailable
		}
	}
	return results, nil
}

func (a *MetadataAuthority) declarationPermissions(ctx context.Context, request referencemeta.DatabaseDeclarationCheck) ([]service.BindingResult, error) {
	query := request.Queries
	request.Queries = slices.Clone(query)
	permissions, err := a.declaration.CheckDatabaseDeclarations(ctx, request)
	if errors.Is(err, access.ErrUnauthenticated) {
		return nil, access.ErrUnauthenticated
	}
	if err != nil || ctx.Err() != nil || len(permissions) != len(query) {
		return nil, ErrUnavailable
	}
	for i, permission := range permissions {
		if permission.Query != query[i] {
			return nil, ErrUnavailable
		}
	}
	return permissions, nil
}

func (a *MetadataAuthority) ReadApprovedDatabaseBindings(ctx context.Context, request referencemeta.DatabaseWorkloadCheck) (referencemeta.DatabaseWorkloadObservation, error) {
	var result referencemeta.DatabaseWorkloadObservation
	if a == nil || a.workload == nil || ctx == nil || ctx.Err() != nil {
		return result, ErrUnavailable
	}
	started := time.Now().UTC()
	q := request.Query
	address := store.Address{AccountID: q.Scope.AccountID, ProjectID: q.Scope.ProjectID,
		ApplicationID: q.Scope.ApplicationID, EnvironmentID: q.Scope.EnvironmentID}
	workloadVault := a.vault
	if a.options.EnvironmentScoped {
		workloadVault = a.options.PrimaryVault
	}
	if q.Scope.InstallationID != a.scope.InstallationID || address != a.scope.Address || q.Scope.VaultNamespace != workloadVault.Namespace ||
		(request.Peer.Role != referencemeta.DatabaseProvisionerRole && request.Peer.Role != referencemeta.DatabaseVerifierRole) ||
		(q.Preparing() && (request.Peer.Role != referencemeta.DatabaseProvisionerRole || !q.Scope.ValidForPreparation() ||
			!workloaddelivery.ValidMaterialDigest(q.PrepareSpecDigest))) ||
		((a.registered != nil || a.options.EnvironmentScoped) && !q.Preparing() && !q.Scope.Valid()) {
		return referencemeta.DatabaseWorkloadObservation{MeasuredAt: started, ExpiresAt: started.Add(time.Second)}, nil
	}
	request.Query.Selectors = slices.Clone(q.Selectors)
	approval, err := a.workload(ctx, request)
	now := time.Now().UTC()
	if err != nil || ctx.Err() != nil || approval.Scope != q.Scope || approval.ServiceAccountID != q.ServiceAccountID ||
		approval.ClientID != q.ClientID || approval.PrepareSpecDigest != q.PrepareSpecDigest ||
		approval.MeasuredAt.Before(started) || approval.MeasuredAt.After(now) ||
		!now.Before(approval.ExpiresAt) {
		return result, ErrUnavailable
	}
	result.MeasuredAt, result.ExpiresAt = approval.MeasuredAt, approval.ExpiresAt
	if approval.Slots == nil {
		return result, nil
	}
	if approval.Vault != a.vault || len(approval.Slots) != len(q.Selectors) || len(approval.Slots) == 0 {
		return result, ErrUnavailable
	}
	approved := make(map[referencemeta.DatabaseWorkloadSelector]ApprovedDatabaseSlot, len(approval.Slots))
	for _, slot := range approval.Slots {
		_, duplicate := approved[slot.Selector]
		if duplicate || (q.Preparing() && slot.Reference != (workloaddelivery.Reference{})) ||
			(!q.Preparing() && !slot.Reference.Valid()) ||
			(a.options.EnvironmentScoped && !q.Preparing() && !workloaddelivery.ValidMaterialDigest(slot.DatabaseBindingDigest)) ||
			((!a.options.EnvironmentScoped || q.Preparing()) && slot.DatabaseBindingDigest != "") {
			return result, ErrUnavailable
		}
		approved[slot.Selector] = slot
	}
	plannedSlots := make([]ApprovedDatabaseSlot, len(q.Selectors))
	for i, selector := range q.Selectors {
		planned, ok := approved[selector]
		if !ok {
			return result, ErrUnavailable
		}
		delete(approved, selector)
		plannedSlots[i] = planned
	}
	if a.registered != nil {
		allowed, err := CheckDatabaseUse(ctx, a.checkSubject, q.ServiceAccountID, q.Selectors)
		if err != nil || !allowed {
			return result, err
		}
	}
	bindings := make([]referencemeta.DatabaseWorkloadBinding, 0, len(q.Selectors))
	cache := make(map[[2]string]observedBinding)
	for i, selector := range q.Selectors {
		var reference *workloaddelivery.Reference
		if !q.Preparing() {
			reference = &plannedSlots[i].Reference
		}
		binding, found, err := a.binding(ctx, cache, selector.SourceID, selector.Version, selector.Key, reference)
		if err != nil {
			return result, err
		}
		if until := binding.observation.ExpiresAt; !until.IsZero() && until.Before(result.ExpiresAt) {
			result.ExpiresAt = until
		}
		if !found {
			return result, nil
		}
		publication := binding.publication
		fact := referencemeta.DatabaseWorkloadBinding{Selector: selector, Vault: publication.Vault, Reference: publication.Binding.Reference,
			SourceRevision: publication.SourceRevision, SourceDigest: publication.SourceDigest, Enrollment: binding.observation.Enrollment}
		if a.options.EnvironmentScoped {
			if !fact.ValidForScope(workloadVault, []string{a.vault.KVMount}, q.Scope) ||
				(len(bindings) != 0 && bindings[0].Enrollment != fact.Enrollment) {
				return result, ErrUnavailable
			}
			if !q.Preparing() {
				liveDigest, err := fact.BindingDigest()
				if err != nil || liveDigest != plannedSlots[i].DatabaseBindingDigest {
					return result, ErrUnavailable
				}
			}
		}
		bindings = append(bindings, fact)
	}
	// A revocation while native metadata was being read closes the entire
	// batch, including any fields already confirmed for another order.
	if a.registered != nil {
		checked := make(map[[2]string]bool, len(cache))
		for _, selector := range q.Selectors {
			current, err := a.closeRegistration(ctx, checked, selector.SourceID, selector.Version)
			if err != nil || !current {
				return result, err
			}
		}
		allowed, err := CheckDatabaseUse(ctx, a.checkSubject, q.ServiceAccountID, q.Selectors)
		if err != nil || !allowed {
			return result, err
		}
	}
	if ctx.Err() != nil || !time.Now().Before(result.ExpiresAt) {
		return result, ErrUnavailable
	}
	result.Bindings = bindings
	return result, nil
}

func (a *MetadataAuthority) binding(ctx context.Context, cache map[[2]string]observedBinding,
	source, version, key string, planned *workloaddelivery.Reference,
) (observedBinding, bool, error) {
	if ctx.Err() != nil || a.find == nil || a.observe == nil {
		return observedBinding{}, false, ErrUnavailable
	}
	identity := [2]string{source, version}
	binding, cached := cache[identity]
	if !cached {
		logical := version
		if a.registered != nil {
			ok, err := a.checkRegistration(ctx, source, version)
			if !ok || err != nil {
				return observedBinding{}, false, err
			}
			logical = "initial"
		}
		publication, err := a.find(ctx, a.scope, source, logical)
		switch {
		case errors.Is(err, ErrNotFound):
			return observedBinding{}, false, nil
		case err != nil || ctx.Err() != nil || publication.Key.Scope != a.scope || publication.Binding.SourceID != source ||
			publication.Binding.LogicalVersion != logical || !a.validPublication(publication):
			return observedBinding{}, false, ErrUnavailable
		}
		if a.registered != nil && !registeredSource(publication.Key, source) {
			return observedBinding{}, false, ErrUnavailable
		}
		keys := publication.Keys()
		if !slices.Contains(keys[:], key) || (planned != nil && publication.Binding.Reference != *planned) {
			return observedBinding{}, false, nil
		}
		started := time.Now().UTC()
		fact, err := a.observe(ctx, publication)
		now := time.Now().UTC()
		if err != nil || ctx.Err() != nil || fact.Vault != publication.Vault || fact.Reference != publication.Binding.Reference ||
			fact.Enrollment != publication.Enrollment ||
			fact.MeasuredAt.Before(started) || fact.MeasuredAt.After(now) || !now.Before(fact.ExpiresAt) || len(fact.Fields) > len(keys) ||
			(len(fact.Fields) == 2 && fact.Fields[0] == fact.Fields[1]) {
			return observedBinding{}, false, ErrUnavailable
		}
		for _, field := range fact.Fields {
			if !slices.Contains(keys[:], field) {
				return observedBinding{}, false, ErrUnavailable
			}
		}
		fact.Fields = slices.Clone(fact.Fields)
		binding = observedBinding{publication: publication, observation: fact}
		cache[identity] = binding
	}
	if planned != nil && binding.publication.Binding.Reference != *planned {
		return observedBinding{}, false, nil
	}
	if !time.Now().Before(binding.observation.ExpiresAt) {
		return observedBinding{}, false, ErrUnavailable
	}
	return binding, slices.Contains(binding.observation.Fields, key), nil
}

func (a *MetadataAuthority) validPublication(publication Publication) bool {
	if !validOpenBaoEnrollment(a.scope, publication.Vault, a.options.EnvironmentScoped, publication.Enrollment) {
		return false
	}
	binding := referencemeta.DatabaseWorkloadBinding{Vault: publication.Vault, Reference: publication.Binding.Reference,
		SourceRevision: publication.SourceRevision, SourceDigest: publication.SourceDigest}
	if !binding.ValidFor(a.vault, []string{a.vault.KVMount}) {
		return false
	}
	if !a.options.EnvironmentScoped {
		return true
	}
	digest, err := publication.sourceDigest()
	return err == nil && digest == publication.SourceDigest
}

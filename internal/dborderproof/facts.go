// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderproof

import (
	"regexp"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

type Principal struct {
	Name string
	UID  string
}

// Settings pins a single Environment and the installed principals and native
// boundaries. The operator's signing issuer is enrolled separately per role.
type Settings struct {
	Scope               dborderowner.Scope
	Audience            string
	ControllerSubjectID string
	CNPGWriter          Principal
	BindingWriter       Principal
	ClusterID           string
	NamespaceUID        string
	Vault               vaultkv.Endpoint
	EnvironmentScoped   bool
}

var (
	orderID  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	sourceID = regexp.MustCompile(`^db-[0-9a-f]{64}$`)
)

func (s Settings) valid() bool {
	address := s.Scope.Address
	controller, service := strings.CutPrefix(s.ControllerSubjectID, "service_account:")
	origin, err := ioriclient.NormalizeOrigin(s.Vault.Origin)
	return jwsv1.ValidID(s.Audience) && jwsv1.ValidID(s.Scope.InstallationID) && jwsv1.ValidID(address.AccountID) &&
		jwsv1.ValidID(address.ProjectID) && jwsv1.ValidApplicationID(address.ApplicationID) && jwsv1.ValidEnvironmentID(address.EnvironmentID) &&
		service && jwsv1.ValidID(controller) && s.CNPGWriter.valid() && s.BindingWriter.valid() &&
		jwsv1.ValidID(s.ClusterID) && jwsv1.ValidJTI(s.NamespaceUID) && err == nil && origin == s.Vault.Origin &&
		(!s.EnvironmentScoped || s.Vault.Namespace == s.openBaoNamespace()) &&
		s.Vault.AuthMode == vaultkv.AuthProtectedOAuth && s.Vault.Validate() == nil
}

func (s Settings) openBaoNamespace() string {
	a := s.Scope.Address
	return databaseidentity.OpenBaoNamespace(s.Scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID)
}

func (p Principal) valid() bool {
	return p.Name != "" && len(p.Name) <= 256 && strings.IndexFunc(p.Name, func(c rune) bool { return c < '!' || c > '~' }) == -1 && jwsv1.ValidJTI(p.UID)
}

func (s Settings) order(fact dborderowner.EffectOrder) bool {
	return fact.Key.Scope == s.Scope && orderID.MatchString(fact.Key.RequestID) && jwsv1.ValidJTI(fact.AttemptID) && jwsv1.ValidJTI(fact.DecisionID)
}

func (s Settings) admission(fact dborderowner.Admission) bool {
	return s.order(dborderowner.EffectOrder{Key: fact.Key, AttemptID: fact.AttemptID, DecisionID: fact.DecisionID}) &&
		fact.Class == spec.DatabaseClassPostgresSmall && fact.ControllerSubjectID == s.ControllerSubjectID &&
		fact.AssignmentGeneration > 0 && fact.SpecRevision > 0 && workloaddelivery.ValidMaterialDigest(fact.SpecDigest) &&
		workloaddelivery.ValidMaterialDigest(fact.ProtectedTargetsDigest)
}

func (s Settings) intent(fact dborderowner.EffectIntent) bool {
	if !s.order(fact.Order) || !workloaddelivery.ValidMaterialDigest(fact.ProviderPlanDigest) ||
		!workloaddelivery.ValidMaterialDigest(fact.TargetDigest) || !workloaddelivery.ValidMaterialDigest(fact.PlanDigest) {
		return false
	}
	actor := Principal{Name: fact.Principal, UID: fact.PrincipalUID}
	switch fact.Operation {
	case dborderowner.CreateCluster, dborderowner.CreateDatabase, dborderowner.CreateMigrationRole, dborderowner.CreateRuntimeRole:
		return actor == s.CNPGWriter && fact.BindingPayloadDigest == ""
	case dborderowner.CreateBinding:
		return actor == s.BindingWriter && workloaddelivery.ValidMaterialDigest(fact.BindingPayloadDigest)
	default:
		return false
	}
}

func (s Settings) permit(fact dborderowner.EffectPermit) bool {
	if !s.intent(fact.Intent) || !jwsv1.ValidJTI(fact.ID) || !jwsv1.ValidJTI(fact.RequestID) ||
		!validTime(fact.ExpiresAt) || !fact.ExpiresAt.Equal(fact.ExpiresAt.Truncate(time.Microsecond)) {
		return false
	}
	if fact.Intent.Operation == dborderowner.CreateBinding {
		return fact.CNPGAttemptID == ""
	}
	return jwsv1.ValidJTI(fact.CNPGAttemptID)
}

func (s Settings) applied(fact dborderowner.EffectOutcome) bool {
	return s.intent(fact.Intent) && jwsv1.ValidJTI(fact.PermitID) && jwsv1.ValidJTI(fact.RequestID) &&
		fact.Disposition == dborderowner.EffectApplied && workloaddelivery.ValidMaterialDigest(fact.NativeDigest)
}

func (s Settings) resources(fact dborderowner.ResourceAttestation) bool {
	r := fact.Resources
	return fact.Key.Scope == s.Scope && orderID.MatchString(fact.Key.RequestID) && jwsv1.ValidJTI(fact.AttemptID) &&
		r.ClusterID == s.ClusterID && r.NamespaceUID == s.NamespaceUID && jwsv1.ValidJTI(r.DatabaseClusterUID) &&
		jwsv1.ValidJTI(r.DatabaseUID) && jwsv1.ValidJTI(r.RuntimeRoleUID) && r.DatabaseClusterUID != r.DatabaseUID &&
		r.DatabaseClusterUID != r.RuntimeRoleUID && r.DatabaseUID != r.RuntimeRoleUID
}

func (s Settings) publication(fact dborderowner.PublicationAttestation) bool {
	binding := fact.Binding
	if s.EnvironmentScoped {
		if !fact.Enrollment.Valid() || fact.Vault.Namespace != s.openBaoNamespace() {
			return false
		}
	} else if fact.Enrollment != (databaseidentity.OpenBaoEnrollment{}) {
		return false
	}
	return s.resources(fact.ResourceAttestation) && fact.Vault == s.Vault && sourceID.MatchString(binding.SourceID) &&
		binding.LogicalVersion == "initial" && binding.Reference.Version == "1" && binding.Reference.Valid() &&
		strings.HasPrefix(binding.Reference.Path, s.Vault.KVMount+"/data/") && strings.HasSuffix(binding.Reference.Path, "/"+binding.SourceID)
}

func (s Settings) native(fact dborderowner.NativeEffectAttestation, role Role) bool {
	if !s.resources(fact.Resources) {
		return false
	}
	count := 4
	if role == PublicationRole {
		if !s.publication(fact.Publication) || fact.Publication.ResourceAttestation != fact.Resources {
			return false
		}
		count++
	} else if role != ResourcesRole || fact.Publication != (dborderowner.PublicationAttestation{}) || fact.Effects[count] != (dborderowner.AppliedEffect{}) {
		return false
	}
	operations := [...]dborderowner.EffectOperation{dborderowner.CreateCluster, dborderowner.CreateDatabase,
		dborderowner.CreateMigrationRole, dborderowner.CreateRuntimeRole, dborderowner.CreateBinding}
	first := fact.Effects[0].Dispatch.Permit.Intent
	if first.Order.Key != fact.Resources.Key || first.Order.AttemptID != fact.Resources.AttemptID {
		return false
	}
	for i, item := range fact.Effects[:count] {
		d, r := item.Dispatch, item.Resolution
		p := d.Permit
		if !s.permit(p) || !s.applied(r.Outcome) || p.Intent.Order != first.Order || p.Intent.ProviderPlanDigest != first.ProviderPlanDigest ||
			p.Intent.Operation != operations[i] || d.RequestID != p.RequestID || r.Outcome.Intent != p.Intent ||
			r.Outcome.PermitID != p.ID || r.Outcome.RequestID != d.RequestID ||
			!workloaddelivery.ValidMaterialDigest(d.ProofDigest) || !workloaddelivery.ValidMaterialDigest(r.ProofDigest) ||
			!validTime(d.ConsumedAt) || !d.ConsumedAt.Before(p.ExpiresAt) || !validTime(r.ResolvedAt) || r.ResolvedAt.Before(d.ConsumedAt) {
			return false
		}
	}
	return true
}

func validTime(t time.Time) bool { return t.Unix() > 0 && t.Year() <= 9999 }

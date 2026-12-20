// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import "github.com/PRO-Robotech/iori/internal/jwsv1"

// AllowsCreateCutRequest checks the reader's selector before the installation
// owner is asked to close ingress. It says nothing about audit completeness.
func (c *CNPGNativeAuditCoverage) AllowsCreateCutRequest(query CNPGNativeAuditCutQuery) bool {
	return c != nil && c.cfg.Epoch.AllowsCreateCutRequest(query)
}

const CNPGKindCreateAuditStatePath = "/internal/cnpg/create-audit/v1"

// AllowsCreateCutRequest binds the exact CREATE selector to this API lifetime
// and installed namespace. The audit window separately proves its coverage.
func (e CNPGNativeAuditCoverageEpoch) AllowsCreateCutRequest(query CNPGNativeAuditCutQuery) bool {
	return query.APIServer == e.APIServer && jwsv1.ValidJTI(query.Challenge) &&
		query.Qualification == (CNPGQualificationAuditQuery{}) && validCNPGNativeCreateAuditQuery(query.Create) &&
		cnpgNativeAuditCoversNamespace(e.Namespace, query.Create.Target.NamespaceTarget)
}

// AllowsQualificationCutRequest checks the selector for the audit authority's
// own qualification collector before requesting a lifecycle barrier.
func (c *CNPGNativeAuditCoverage) AllowsQualificationCutRequest(query CNPGNativeAuditCutQuery) bool {
	return c != nil && query.APIServer == c.cfg.Epoch.APIServer && jwsv1.ValidJTI(query.Challenge) &&
		query.Create == (CNPGCreateAuditQuery{}) && cnpgNativeQualificationAuditManager(query.Qualification) != "" &&
		cnpgNativeAuditCoversNamespace(c.cfg.Epoch.Namespace, query.Qualification.Target.NamespaceTarget)
}

func cnpgNativeAuditCoversNamespace(enrolled, requested NamespaceTarget) bool {
	return enrolled == requested || enrolled.Namespace == cnpgInfrastructureNamespace && enrolled == cnpgInstallationNamespace(requested)
}

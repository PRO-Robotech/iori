// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import "github.com/PRO-Robotech/iori/internal/jwsv1"

// AllowsCreateCutRequest checks the reader's selector before the installation
// owner is asked to close ingress. It says nothing about audit completeness.
func (c *CNPGNativeAuditCoverage) AllowsCreateCutRequest(query CNPGNativeAuditCutQuery) bool {
	return c != nil && query.APIServer == c.cfg.Epoch.APIServer && jwsv1.ValidJTI(query.Challenge) &&
		query.Qualification == (CNPGQualificationAuditQuery{}) && validCNPGNativeCreateAuditQuery(query.Create) &&
		cnpgNativeAuditCoversNamespace(c.cfg.Epoch.Namespace, query.Create.Target.NamespaceTarget)
}

func cnpgNativeAuditCoversNamespace(enrolled, requested NamespaceTarget) bool {
	return enrolled == requested || enrolled.Namespace == cnpgInfrastructureNamespace && enrolled == cnpgInstallationNamespace(requested)
}

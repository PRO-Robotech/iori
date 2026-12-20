// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"strings"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
)

var cnpgMigrationClientIssuers = [...]kindPKIRole{
	cnpgMigrationClientIssuer(dbordereffect.CNPGMigrationReplicationIssuer, "-pg-replication"),
	cnpgMigrationClientIssuer(dbordereffect.CNPGMigrationBrokerIssuer, "-pg-migration-broker"),
}

func cnpgMigrationClientIssuer(issuer, suffix string) kindPKIRole {
	return kindPKIRole{name: strings.TrimPrefix(issuer, "bao-"), namespace: "prt-cnpg", authority: "iori-postgres",
		commonName: "iori-*" + suffix, databaseUser: true, databaseClientSuffix: suffix}
}

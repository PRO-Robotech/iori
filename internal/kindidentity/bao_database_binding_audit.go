// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"errors"
	"net/http"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
)

const (
	databaseBindingAuditDevice = "mvp"
	databaseBindingAuditMount  = dbordereffect.OpenBaoAuditJournalMount
	databaseBindingAuditDir    = dbordereffect.OpenBaoAuditJournalDir
	databaseBindingAuditName   = dbordereffect.OpenBaoAuditJournalName
	databaseBindingAuditFile   = dbordereffect.OpenBaoAuditJournalPath
)

// Bootstrap configures this header with the initial root token. Reconciliation
// reads the two entries and withholds readiness if either one drifts.
func (b baoClient) configureDatabaseBindingAudit(ctx context.Context, token string) error {
	if err := b.call(ctx, http.MethodPost, dbordereffect.OpenBaoEffectAuditHeaderPath(), token, []byte(`{"hmac":true}`), nil); err != nil {
		return err
	}
	return verifyDatabaseBindingAudit(func(path string) (map[string]any, error) {
		var result struct {
			Data map[string]any `json:"data"`
		}
		if err := b.call(ctx, http.MethodGet, path, token, nil, &result); err != nil {
			return nil, err
		}
		return result.Data, nil
	})
}

func verifyDatabaseBindingAudit(read func(string) (map[string]any, error)) error {
	devices, err := read(dbordereffect.OpenBaoAuditDevicesPath)
	if err != nil {
		return err
	}
	if !dbordereffect.OpenBaoBindingAuditFileConfigured(devices, databaseBindingAuditDevice, databaseBindingAuditFile) {
		return errors.New("OpenBao database binding audit file device is not enrolled")
	}
	header, err := read(dbordereffect.OpenBaoEffectAuditHeaderPath())
	if err != nil {
		return err
	}
	if !dbordereffect.OpenBaoEffectAuditHeaderConfigured(header) {
		return errors.New("OpenBao database binding audit correlation header must use HMAC")
	}
	return nil
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/platformsecrets"
)

const (
	databaseV2PublicMap  = "openbao-database-v2-public"
	databaseV2MountPath  = platformsecrets.Mount + "/data/prt-iori/database-v2/"
	databaseV2SeedAgent  = "iori-database-v2-runtime-material"
	databaseV2Platform   = "iori-database-v2-platform-material"
	databaseV2Proxy      = "iori-database-v2-proxy-material"
	databaseV2AuditEpoch = "audit-epoch/v1"
)

func databaseV2MaterialReader(role FoundationRole, records []string, nativeJobSigning bool) []foundationWrite {
	rules := make([]foundationACLRule, 0, len(records))
	for _, record := range records {
		rules = append(rules, foundationACLRule{path: databaseV2MountPath + record})
	}
	if nativeJobSigning && role.Name == databaseV2SeedAgent {
		rules = append(rules, foundationACLRule{path: nativeJobSigningPath})
	}
	return foundationRoleWrites(role, rules)
}

var databaseV2MaterialReaders = [...]struct {
	role    FoundationRole
	records []string
}{
	{FoundationRole{databaseV2SeedAgent, "prt-iori", "iori-controller"}, []string{"fingerprint/v1", "issuance-seed/v1",
		"permit-seed/v1", "outcome-seed/v1", "resources-seed/v1", "publication-seed/v1"}},
	{FoundationRole{databaseV2Platform, "prt-openbao", "openbao-platform-controller"}, []string{"grant-seed/v1", "enrollment-lease-seed/v1"}},
	{FoundationRole{databaseV2Proxy, "prt-iori", "iori-proxy"}, []string{"admission-seed/v1", "approval-seed/v1"}},
}

func databaseV2FoundationMaterials(nativeJobSigning bool) []foundationWrite {
	var writes []foundationWrite
	for _, reader := range databaseV2MaterialReaders {
		writes = append(writes, databaseV2MaterialReader(reader.role, reader.records, nativeJobSigning)...)
	}
	return writes
}

// initializeDatabaseV2Materials is part of the existing OpenBao installation
// bootstrap. CAS0 keeps identities stable across retries. Only public keys,
// the epoch selector and its native audit hash leave this routine.
func (b baoClient) initializeDatabaseV2Materials(ctx context.Context, token string) (map[string]string, error) {
	var fingerprint [32]byte
	if _, err := rand.Read(fingerprint[:]); err != nil {
		return nil, err
	}
	existing, err := b.ensureDatabaseV2Material(ctx, token, "fingerprint/v1", base64.StdEncoding.EncodeToString(fingerprint[:]), databaseV2SecretValid)
	clear(fingerprint[:])
	if err != nil || !databaseV2SecretValid(existing) {
		return nil, errors.New("OpenBao database fingerprint material is unavailable")
	}
	purposes := [...]string{"issuance", "grant", "enrollment-lease", "permit", "outcome", "resources", "publication", "admission", "approval", "close"}
	public := make(map[string]string, len(purposes)+2)
	seen := make(map[string]bool, len(purposes))
	for _, purpose := range purposes {
		var generated [ed25519.SeedSize]byte
		if _, err := rand.Read(generated[:]); err != nil {
			return nil, err
		}
		saved, err := b.ensureDatabaseV2Material(ctx, token, purpose+"-seed/v1", base64.StdEncoding.EncodeToString(generated[:]), databaseV2SecretValid)
		clear(generated[:])
		if err != nil {
			return nil, err
		}
		seed, err := base64.StdEncoding.Strict().DecodeString(saved)
		if err != nil || len(seed) != ed25519.SeedSize {
			clear(seed)
			return nil, errors.New("invalid OpenBao database signing seed")
		}
		private := ed25519.NewKeyFromSeed(seed)
		clear(seed)
		pub := base64.RawURLEncoding.EncodeToString(private[ed25519.SeedSize:])
		clear(private)
		if seen[pub] {
			return nil, errors.New("OpenBao database signing roles share a key")
		}
		seen[pub], public[purpose+".ed25519"] = true, pub
	}
	epoch, err := uuid.NewRandom()
	if err != nil {
		return nil, err
	}
	public["auditEpoch"], err = b.ensureDatabaseV2Material(ctx, token, databaseV2AuditEpoch, epoch.String(), jwsv1.ValidJTI)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(map[string]string{
		"input": dbordereffect.OpenBaoBindingAuditEpochInput(dbordereffect.OpenBaoAuditSource{DeviceEpoch: public["auditEpoch"]}),
	})
	if err != nil {
		return nil, err
	}
	var reply struct {
		Data struct{ Hash string } `json:"data"`
	}
	if err := b.call(ctx, http.MethodPost, databaseBindingAuditHashPath, token, body, &reply); err != nil ||
		!validSPKIHash(strings.TrimPrefix(reply.Data.Hash, "hmac-sha256:")) || !strings.HasPrefix(reply.Data.Hash, "hmac-sha256:") {
		return nil, errors.New("the installed OpenBao database audit epoch could not be confirmed")
	}
	public["auditEpochHmac"] = reply.Data.Hash
	return public, nil
}

func (b baoClient) ensureDatabaseV2Material(ctx context.Context, token, name, value string, valid func(string) bool) (string, error) {
	return b.ensureBootstrapMaterial(ctx, token, databaseV2MountPath+name, value, valid)
}

func (b baoClient) ensureBootstrapMaterial(ctx context.Context, token, path, value string, valid func(string) bool) (string, error) {
	data, err := b.readDatabaseEnrollmentRecord(ctx, token, path)
	if err != nil {
		return "", err
	}
	if data == nil {
		body, err := json.Marshal(map[string]any{"options": map[string]int{"cas": 0}, "data": map[string]string{"value": value}})
		if err != nil {
			return "", err
		}
		writeErr := b.call(ctx, http.MethodPost, path, token, body, nil)
		clear(body)
		data, err = b.readDatabaseEnrollmentRecord(ctx, token, path)
		if err != nil || data == nil {
			return "", errors.Join(errors.New("could not confirm OpenBao bootstrap material"), writeErr, err)
		}
	}
	return bootstrapMaterialValue(data, valid)
}

func bootstrapMaterialValue(data map[string]any, valid func(string) bool) (string, error) {
	values, _ := data["data"].(map[string]any)
	meta, _ := data["metadata"].(map[string]any)
	saved, _ := values["value"].(string)
	if len(values) != 1 || meta["version"] != json.Number("1") || meta["destroyed"] != false || meta["deletion_time"] != "" || !valid(saved) {
		return "", errors.New("invalid OpenBao bootstrap material version")
	}
	return saved, nil
}

func databaseV2SecretValid(value string) bool {
	raw, err := base64.StdEncoding.Strict().DecodeString(value)
	defer clear(raw)
	return err == nil && len(raw) == 32 && ([32]byte)(raw) != ([32]byte{}) && base64.StdEncoding.EncodeToString(raw) == value
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/metricsattempt"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

const (
	baoMetricsProfileEnv  = "IORI_OPENBAO_METRICS_ATTEMPT_PROFILE"
	baoMetricsProfileFile = "/etc/iori/metrics-attempt/profile.json"
	baoMetricsConfig      = metricsattempt.Mount + "/config"
	baoMetricsTokenTTL    = 60
)

var errMetricsProfile = errors.New("invalid OpenBao metrics attempt profile")

type baoMetricsRegistry struct {
	role     FoundationRole
	shards   []string
	policy   string
	metadata map[string]string
}

func configuredMetricsRegistry() (*baoMetricsRegistry, error) {
	switch os.Getenv(baoMetricsProfileEnv) {
	case "":
		return nil, nil
	case baoMetricsProfileFile:
		raw, err := readProjected(baoMetricsProfileFile)
		if err != nil {
			return nil, errMetricsProfile
		}
		return decodeMetricsRegistry(raw, time.Now())
	default:
		return nil, errMetricsProfile
	}
}

func decodeMetricsRegistry(raw []byte, now time.Time) (*baoMetricsRegistry, error) {
	if len(raw) > 4<<10 {
		return nil, errMetricsProfile
	}
	profile, err := nativecreate.DecodeObject(raw)
	installation, _ := profile["installationId"].(string)
	generation, _ := profile["generation"].(string)
	fence, _ := profile["fenceAt"].(string)
	fenceAt, timeErr := time.Parse(time.RFC3339Nano, fence)
	paths, pathErr := metricsattempt.ShardPaths(installation, generation)
	if err != nil || len(profile) != 4 || profile["version"] != json.Number("1") || installation != platformInstallationID ||
		pathErr != nil || timeErr != nil || fenceAt.Unix() <= 0 || fenceAt.After(now) {
		return nil, errMetricsProfile
	}
	acl := make(map[string]databaseEnrollmentACL, len(paths))
	for _, path := range paths {
		acl[path] = databaseEnrollmentACL{Capabilities: []string{"read", "update"}}
	}
	policy, err := json.Marshal(map[string]any{"path": acl})
	if err != nil {
		return nil, errMetricsProfile
	}
	return &baoMetricsRegistry{
		role:   FoundationRole{Name: "iori-metrics-attempt-" + generation, Namespace: "prt-iori", ServiceAccount: "iori-proxy"},
		shards: paths[:], policy: string(policy), metadata: metricsattempt.ShardMetadata(installation, generation, fenceAt),
	}, nil
}

func (r *baoMetricsRegistry) policyPath() string { return "sys/policies/acl/" + r.role.Name }

func metricsMetadataPath(dataPath string) string {
	return metricsattempt.Mount + "/metadata/" + strings.TrimPrefix(dataPath, metricsattempt.Mount+"/data/")
}

func (r *baoMetricsRegistry) auditRules() []foundationACLRule {
	if r == nil {
		return nil
	}
	rules := []foundationACLRule{{path: baoMetricsConfig}, {path: r.policyPath()}, {path: r.role.Path()}}
	for _, path := range r.shards {
		rules = append(rules, foundationACLRule{path: metricsMetadataPath(path)})
	}
	return rules
}

// initialize runs under the one-time Shamir initialization claim, with the
// initial root credential before it is revoked. It has no recovery path and
// no caller in the periodic reconciler. A new profile cannot start it over
// an initialized or previously claimed store, including a restored store.
func (r *baoMetricsRegistry) initialize(ctx context.Context, bao baoClient, root string) error {
	if err := bao.call(ctx, http.MethodPost, "sys/mounts/"+metricsattempt.Mount, root, []byte(`{"type":"kv","options":{"version":"2"}}`), nil); err != nil {
		return err
	}
	if _, err := bao.readKVConfig(ctx, root, baoMetricsConfig); err != nil {
		return err
	}
	if err := bao.call(ctx, http.MethodPost, baoMetricsConfig, root, []byte(`{"cas_required":true,"metadata_cas_required":true,"max_versions":1,"delete_version_after":"0s"}`), nil); err != nil {
		return err
	}
	metadata, err := json.Marshal(map[string]any{"metadata_cas": 0, "custom_metadata": r.metadata})
	if err != nil {
		return errMetricsProfile
	}
	for _, path := range r.shards {
		if err := bao.call(ctx, http.MethodPost, path, root, []byte(`{"options":{"cas":0},"data":{"entries":{}}}`), nil); err != nil {
			return err
		}
		if err := bao.call(ctx, http.MethodPost, metricsMetadataPath(path), root, metadata, nil); err != nil {
			return err
		}
	}
	read := func(ctx context.Context, path string) (map[string]any, error) {
		return bao.readDatabaseEnrollmentRecord(ctx, root, path)
	}
	if err := r.checkKV(ctx, read, true); err != nil {
		return err
	}
	if err := bao.writeKindPKI(ctx, root, r.policyPath(), map[string]any{
		"policy": r.policy, "cas": "-1", "cas_required": true,
	}, nil); err != nil {
		return err
	}
	role := foundationAuthRoleConfig(r.role)
	role.TokenType, role.TokenTTL, role.TokenMaxTTL = "service", baoMetricsTokenTTL, baoMetricsTokenTTL
	body, err := json.Marshal(role)
	if err != nil {
		return errMetricsProfile
	}
	if err := bao.call(ctx, http.MethodPost, r.role.Path(), root, body, nil); err != nil {
		return err
	}
	return r.checkAuthorization(ctx, read)
}

type metricsRegistryRead func(context.Context, string) (map[string]any, error)

func (r *baoMetricsRegistry) checkKV(ctx context.Context, read metricsRegistryRead, initializing bool) error {
	config, err := read(ctx, baoMetricsConfig)
	if err != nil || config["cas_required"] != true || config["metadata_cas_required"] != true ||
		config["max_versions"] != json.Number("1") || config["delete_version_after"] != "0s" {
		return errors.Join(errors.New("unexpected OpenBao metrics KV configuration"), err)
	}
	for _, path := range r.shards {
		path = metricsMetadataPath(path)
		data, err := read(ctx, path)
		version, _ := data["current_version"].(json.Number)
		current, versionErr := strconv.ParseUint(version.String(), 10, 64)
		versions, _ := data["versions"].(map[string]any)
		latest, _ := versions[version.String()].(map[string]any)
		keyMax := data["max_versions"]
		if err != nil || versionErr != nil || current == 0 || initializing && current != 1 || len(versions) != 1 ||
			latest["deletion_time"] != "" || latest["destroyed"] != false || data["delete_version_after"] != "0s" ||
			data["current_metadata_version"] != json.Number("1") || !metricsattempt.MatchesShardMetadata(data["custom_metadata"], r.metadata) ||
			(keyMax != json.Number("0") && keyMax != json.Number("1")) {
			return errors.Join(fmt.Errorf("OpenBao metrics shard is unavailable at %s", path), err)
		}
	}
	return ctx.Err()
}

func (r *baoMetricsRegistry) checkAuthorization(ctx context.Context, read metricsRegistryRead) error {
	policy, err := read(ctx, r.policyPath())
	if err != nil || policy["name"] != r.role.Name || policy["policy"] != r.policy || policy["cas_required"] != true {
		return errors.Join(errors.New("unexpected OpenBao metrics Proxy policy"), err)
	}
	role, err := read(ctx, r.role.Path())
	if err != nil {
		return err
	}
	expected := baoAuditRole{role: r.role, audience: r.role.Audience(), ttl: baoMetricsTokenTTL, tokenType: "service"}
	if fields := expected.differentFields(role); len(fields) != 0 {
		return fmt.Errorf("unexpected OpenBao metrics Proxy role fields %v", fields)
	}
	return ctx.Err()
}

func (r *baoMetricsRegistry) audit(ctx context.Context, auditor platformKubernetesSession) error {
	if r == nil {
		return nil
	}
	read := func(ctx context.Context, path string) (map[string]any, error) {
		return readBaoAudit(ctx, auditor, path)
	}
	if err := r.checkKV(ctx, read, false); err != nil {
		return err
	}
	return r.checkAuthorization(ctx, read)
}

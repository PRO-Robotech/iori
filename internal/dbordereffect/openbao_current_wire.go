// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const maxOpenBaoCurrentValues = maxOpenBaoBindingRequest + (8 << 10)

type openBaoCurrentGeneration struct {
	KeyCreated, KeyUpdated, VersionCreated string
	OldestVersion, MaxVersions             int64
	DeleteVersionAfter                     time.Duration
	CASRequired                            bool
}

type openBaoCurrentProbes struct {
	reader        *openBaoCurrentReader
	query         OpenBaoBindingReadQuery
	observationID string
	client        *http.Client
	tokens        map[[sha256.Size]byte]bool
}

func (r *openBaoCurrentReader) probes(query OpenBaoBindingReadQuery, observationID string, serverKey [sha256.Size]byte) *openBaoCurrentProbes {
	client := openBaoBindingClient(OpenBaoBrokerConfig{RootCAs: r.cfg.RootCAs, Timeout: r.cfg.Timeout})
	transport := client.Transport.(*http.Transport)
	transport.TLSClientConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
			sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != serverKey {
			return ErrUnresolvedOpenBaoBinding
		}
		return nil
	}
	return &openBaoCurrentProbes{reader: r, query: query, observationID: observationID, client: client, tokens: make(map[[sha256.Size]byte]bool, 3)}
}

func (p *openBaoCurrentProbes) readMetadata(ctx context.Context, probe OpenBaoCurrentProbe) (openBaoCurrentGeneration, string, error) {
	vault := p.query.Target.Vault
	key := strings.TrimPrefix(p.query.Target.Binding.Reference.Path, vault.KVMount+"/data/")
	raw, err := p.get(ctx, OpenBaoCurrentAccess{Query: p.query, ObservationID: p.observationID, Role: p.reader.cfg.MetadataRole,
		Probe: probe, Path: vault.KVMount + "/metadata/" + key}, p.reader.cfg.IssueMetadata, maxOpenBaoBindingResponse)
	if err != nil {
		return openBaoCurrentGeneration{}, "", ErrUnresolvedOpenBaoBinding
	}
	defer clear(raw)
	data, id := openBaoCurrentData(raw)
	generation, ok := decodeOpenBaoCurrentGeneration(data)
	if !ok {
		return openBaoCurrentGeneration{}, "", ErrUnresolvedOpenBaoBinding
	}
	return generation, id, nil
}

func (p *openBaoCurrentProbes) readValues(ctx context.Context) (string, OpenBaoBindingValues, string, error) {
	raw, err := p.get(ctx, OpenBaoCurrentAccess{Query: p.query, ObservationID: p.observationID, Role: p.reader.cfg.ValuesRole,
		Probe: OpenBaoVersionOne, Path: p.query.Target.Binding.Reference.Path, Version: "1"}, p.reader.cfg.IssueValues, maxOpenBaoCurrentValues)
	if err != nil {
		return "", OpenBaoBindingValues{}, "", ErrUnresolvedOpenBaoBinding
	}
	defer clear(raw)
	data, id := openBaoCurrentData(raw)
	values, _ := data["data"].(map[string]any)
	meta, _ := data["metadata"].(map[string]any)
	creation := liveOpenBaoCurrentVersion(meta)
	ca, _ := values["ca"].(string)
	dsn, _ := values["dsn"].(string)
	if !fields(data, "data", "metadata") || !fields(values, "ca", "dsn") || ca == "" || dsn == "" ||
		!fields(meta, "created_time", "deletion_time", "destroyed", "custom_metadata", "version") ||
		!emptyOpenBaoCustomMetadata(meta["custom_metadata"]) || meta["version"] != json.Number("1") || creation == "" {
		return "", OpenBaoBindingValues{}, "", ErrUnresolvedOpenBaoBinding
	}
	return creation, OpenBaoBindingValues{CA: ca, DSN: dsn}, id, nil
}

func (p *openBaoCurrentProbes) get(ctx context.Context, access OpenBaoCurrentAccess, issue IssueOpenBaoCurrentCredential, limit int64) ([]byte, error) {
	started := time.Now()
	secret, err := issue(ctx, access)
	if err != nil || ctx.Err() != nil || secret.Access != access || !time.Now().Before(secret.ExpiresAt) ||
		secret.ExpiresAt.After(started.Add(maxOpenBaoBindingTTL)) ||
		len(secret.Token) > maxOpenBaoBindingToken || !openBaoBindingToken.MatchString(secret.Token) {
		return nil, ErrUnresolvedOpenBaoBinding
	}
	fingerprint := sha256.Sum256([]byte(secret.Token))
	if p.tokens[fingerprint] {
		return nil, ErrUnresolvedOpenBaoBinding
	}
	p.tokens[fingerprint] = true
	ctx, cancel := context.WithDeadline(ctx, secret.ExpiresAt)
	defer cancel()
	endpoint := p.reader.origin
	endpoint.Path = "/v1/" + access.Path
	if access.Version != "" {
		endpoint.RawQuery = url.Values{"version": {access.Version}}.Encode()
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, ErrUnresolvedOpenBaoBinding
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Cache-Control", "no-cache, no-store")
	request.Header.Set("X-Vault-No-Request-Forwarding", "true")
	request.Header.Set("X-Vault-Token", secret.Token)
	if namespace := access.Query.Source.Vault.Namespace; namespace != "" {
		request.Header.Set("X-Vault-Namespace", namespace)
	}
	response, err := p.client.Do(request)
	if err != nil {
		return nil, ErrUnresolvedOpenBaoBinding
	}
	defer response.Body.Close()
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusOK || err != nil || mediaType != "application/json" ||
		len(response.Header.Values("Content-Type")) != 1 || len(response.Header.Values("Content-Encoding")) != 0 ||
		response.ContentLength > limit {
		return nil, ErrUnresolvedOpenBaoBinding
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil || ctx.Err() != nil || int64(len(raw)) > limit {
		clear(raw)
		return nil, ErrUnresolvedOpenBaoBinding
	}
	return raw, nil
}

func openBaoCurrentData(raw []byte) (map[string]any, string) {
	root := jsonObject(raw)
	id, _ := root["request_id"].(string)
	if !openBaoRequestID.MatchString(id) || id == "00000000-0000-0000-0000-000000000000" ||
		!fields(root, "request_id", "lease_id", "lease_duration", "renewable", "auth", "wrap_info", "warnings", "mount_type", "data") ||
		root["lease_id"] != "" || root["lease_duration"] != json.Number("0") || root["renewable"] != false ||
		root["auth"] != nil || root["wrap_info"] != nil || (root["mount_type"] != nil && root["mount_type"] != "kv") {
		return nil, ""
	}
	if warnings := root["warnings"]; warnings != nil {
		array, ok := warnings.([]any)
		if !ok || len(array) != 0 {
			return nil, ""
		}
	}
	data, _ := root["data"].(map[string]any)
	return data, id
}

func decodeOpenBaoCurrentGeneration(data map[string]any) (openBaoCurrentGeneration, bool) {
	var generation openBaoCurrentGeneration
	versions, _ := data["versions"].(map[string]any)
	version, _ := versions["1"].(map[string]any)
	versionCreated := liveOpenBaoCurrentVersion(version)
	first, _ := data["created_time"].(string)
	last, _ := data["updated_time"].(string)
	created, updated, versionTime := auditTime(first), auditTime(last), auditTime(versionCreated)
	oldest, oldOK := openBaoCurrentInteger(data["oldest_version"])
	maximum, maxOK := openBaoCurrentInteger(data["max_versions"])
	cas, casOK := data["cas_required"].(bool)
	deletion, _ := data["delete_version_after"].(string)
	deleteAfter, err := time.ParseDuration(deletion)
	if !fields(data, "cas_required", "created_time", "current_version", "delete_version_after", "max_versions", "oldest_version",
		"updated_time", "custom_metadata", "versions") || data["current_version"] != json.Number("1") ||
		!emptyOpenBaoCustomMetadata(data["custom_metadata"]) || len(versions) != 1 ||
		!fields(version, "created_time", "deletion_time", "destroyed") || versionCreated == "" ||
		created.IsZero() || updated.IsZero() || created.After(versionTime) || updated.Before(versionTime) ||
		!oldOK || oldest > 1 || !maxOK || !casOK || err != nil || deleteAfter < 0 {
		return generation, false
	}
	return openBaoCurrentGeneration{KeyCreated: first, KeyUpdated: last, VersionCreated: versionCreated,
		OldestVersion: oldest, MaxVersions: maximum, DeleteVersionAfter: deleteAfter, CASRequired: cas}, true
}

func openBaoCurrentInteger(value any) (int64, bool) {
	num, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	parsed, err := strconv.ParseInt(string(num), 10, 64)
	return parsed, err == nil && parsed >= 0 && string(num) == strconv.FormatInt(parsed, 10)
}

func liveOpenBaoCurrentVersion(meta map[string]any) string {
	text, _ := meta["created_time"].(string)
	if auditTime(text).IsZero() || meta["deletion_time"] != "" || meta["destroyed"] != false {
		return ""
	}
	return text
}

func emptyOpenBaoCustomMetadata(raw any) bool {
	obj, ok := raw.(map[string]any)
	return raw == nil || (ok && len(obj) == 0)
}
